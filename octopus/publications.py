import hashlib
import json
import time
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from octopus.api import Octopus, Project, public_date
from octopus.providers.base import ProviderError


router = APIRouter(prefix="/v1/publications", tags=["Publicaciones"])


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: str = Field(min_length=1, max_length=128)
    format: Literal["post", "story", "reel"] = "post"
    text: str = Field(default="", max_length=64000)
    media_id: str | None = Field(default=None, min_length=1, max_length=128)


class Draft(BaseModel):
    model_config = ConfigDict(extra="forbid")

    targets: list[Target] = Field(min_length=1, max_length=25)
    scheduled_at: AwareDatetime | None = None


def publication_view(conn, row) -> dict:
    rows = conn.execute(
        """SELECT d.*, a.platform FROM deliveries d JOIN accounts a ON a.id=d.account_id
           WHERE d.publication_id=? ORDER BY d.rowid""", (row["id"],),
    ).fetchall()
    deliveries = []
    for item in rows:
        delivery = {key: item[key] for key in (
            "id", "account_id", "platform", "format", "text", "media_id", "status", "attempts", "external_id", "url",
        )}
        delivery["error"] = {"code": item["error"], "message": item["error_message"]} if item["error"] else None
        deliveries.append(delivery)
    statuses = {item["status"] for item in deliveries}
    if len(statuses) == 1:
        status = next(iter(statuses))
    elif statuses & {"queued", "publishing"}:
        status = "in_progress"
    elif "published" in statuses:
        status = "partial"
    elif "unknown" in statuses:
        status = "unknown"
    elif "draft" in statuses:
        status = "draft"
    else:
        status = "failed"
    return {
        "id": row["id"], "status": status, "created_at": public_date(row["created_at"]),
        "scheduled_at": public_date(row["scheduled_at"]), "confirmed_at": public_date(row["confirmed_at"]),
        "deliveries": deliveries,
    }


def project_publication(conn, project: str, publication_id: str):
    row = conn.execute("SELECT * FROM publications WHERE project_id=? AND id=?", (project, publication_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Publicación inexistente.")
    return row


@router.post("", status_code=201)
def create_draft(
    form: Draft, project: Project, service: Octopus,
    idempotency_key: Annotated[str, Header(min_length=1, max_length=128)],
) -> dict:
    if not idempotency_key.strip():
        raise HTTPException(422, "Idempotency-Key no puede quedar vacía.")
    keys = {(target.account_id, target.format) for target in form.targets}
    if len(keys) != len(form.targets):
        raise HTTPException(422, "Cada cuenta y formato debe aparecer una sola vez en el borrador.")
    try:
        scheduled = form.scheduled_at.timestamp() if form.scheduled_at else None
        public_date(scheduled)
    except (OverflowError, OSError, ValueError):
        raise HTTPException(422, "Fecha programada inválida.") from None
    payload = {"targets": [target.model_dump() for target in form.targets], "scheduled_at": scheduled}
    request_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    now = time.time()
    publication_id = uuid4().hex
    with service.store.connect(write=True) as conn:
        existing = conn.execute(
            "SELECT * FROM publications WHERE project_id=? AND idempotency_key=?", (project, idempotency_key),
        ).fetchone()
        if existing is not None:
            if existing["request_hash"] != request_hash:
                raise HTTPException(409, "Idempotency-Key ya se usó con otro contenido.")
            return publication_view(conn, existing)
        if scheduled is not None and scheduled <= now:
            raise HTTPException(422, "La fecha programada debe estar en el futuro.")
        x_texts = set()
        for target in form.targets:
            account = conn.execute(
                "SELECT * FROM accounts WHERE project_id=? AND id=?", (project, target.account_id),
            ).fetchone()
            if account is None:
                raise HTTPException(404, "Cuenta inexistente.")
            if account["state"] != "connected":
                raise HTTPException(409, "Volvé a conectar la cuenta antes de preparar la publicación.")
            provider = service.providers.get(account["platform"])
            if provider is None or not provider.configured:
                raise HTTPException(503, "La red social no está configurada.")
            content_type = None
            if target.media_id is not None:
                media = conn.execute(
                    "SELECT content_type FROM media WHERE project_id=? AND id=?", (project, target.media_id),
                ).fetchone()
                if media is None:
                    raise HTTPException(404, "Archivo inexistente.")
                content_type = media["content_type"]
            if account["platform"] == "x":
                normalized = (" ".join(target.text.split()).casefold(), target.media_id)
                if normalized in x_texts:
                    raise HTTPException(422, "En X enviá contenido distinto a cada cuenta.")
                x_texts.add(normalized)
            try:
                provider.validate(service.store.account_kind(account), target.format, target.text, content_type)
            except ProviderError as exc:
                raise HTTPException(422, {"code": exc.code, "message": str(exc), "account_id": target.account_id}) from None
        conn.execute(
            """INSERT INTO publications (id, project_id, idempotency_key, request_hash, created_at, scheduled_at)
               VALUES (?, ?, ?, ?, ?, ?)""", (publication_id, project, idempotency_key, request_hash, now, scheduled),
        )
        conn.executemany(
            """INSERT INTO deliveries (id, project_id, publication_id, account_id, format, text, media_id, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'draft')""",
            [(uuid4().hex, project, publication_id, item.account_id, item.format, item.text, item.media_id) for item in form.targets],
        )
        return publication_view(conn, project_publication(conn, project, publication_id))


@router.get("")
def list_publications(project: Project, service: Octopus) -> dict:
    with service.store.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM publications WHERE project_id=? ORDER BY created_at DESC LIMIT 100", (project,),
        ).fetchall()
        return {"publications": [publication_view(conn, row) for row in rows]}


@router.get("/{publication_id}")
def get_publication(publication_id: str, project: Project, service: Octopus) -> dict:
    with service.store.connect() as conn:
        return publication_view(conn, project_publication(conn, project, publication_id))


@router.post("/{publication_id}/confirm")
def confirm(publication_id: str, project: Project, service: Octopus) -> dict:
    now = time.time()
    with service.store.connect(write=True) as conn:
        row = project_publication(conn, project, publication_id)
        if row["confirmed_at"] is not None:
            return publication_view(conn, row)
        if row["scheduled_at"] is not None and row["scheduled_at"] <= now:
            raise HTTPException(409, "La fecha del borrador ya pasó. Prepará otro con una fecha futura.")
        updated = conn.execute(
            """UPDATE deliveries SET status='queued', next_attempt=? WHERE publication_id=? AND status='draft'""",
            (row["scheduled_at"] or now, publication_id),
        ).rowcount
        if not updated:
            raise HTTPException(409, "El borrador ya no tiene envíos pendientes de confirmar.")
        conn.execute("UPDATE publications SET confirmed_at=? WHERE id=?", (now, publication_id))
        return publication_view(conn, project_publication(conn, project, publication_id))


@router.delete("/{publication_id}")
def cancel(publication_id: str, project: Project, service: Octopus) -> dict:
    with service.store.connect(write=True) as conn:
        row = project_publication(conn, project, publication_id)
        conn.execute(
            """UPDATE deliveries SET status='canceled', next_attempt=NULL, error=NULL, error_message=NULL
               WHERE publication_id=? AND status IN ('draft', 'queued')""", (publication_id,),
        )
        return publication_view(conn, row)
