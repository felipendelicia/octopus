import asyncio
import logging
import secrets
from contextlib import asynccontextmanager, suppress
from typing import Annotated
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Response
from pydantic import BaseModel, StringConstraints
from starlette.routing import Route

from octopus import mcp_oauth, media, oauth, publications
from octopus.api import Octopus, Project, Service, require_admin
from octopus.config import Settings
from octopus.mcp_server import create_http_mcp
from octopus.providers.base import Provider
from octopus.providers.linkedin import LinkedInProvider
from octopus.providers.meta import FacebookProvider, InstagramProvider
from octopus.providers.x import XProvider
from octopus.store import Store
from octopus.worker import PublicationWorker


class NewProject(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


def describe_formats(provider: Provider, *, allow_story: bool = True) -> dict:
    return {
        format: {"text_only": None in types, "media_types": [item for item in types if item]}
        for format, types in getattr(provider, "formats", {}).items()
        if allow_story or format != "story"
    }


class SensitiveAccessLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) == 5 and isinstance(args[2], str):
            path, separator, _ = args[2].partition("?")
            if separator and path.startswith(("/oauth/", "/media/")):
                record.args = (*args[:2], path, *args[3:])
        return True


def create_app(settings: Settings | None = None, providers: dict[str, Provider] | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    if providers is None:
        providers = {
            adapter.platform: adapter(settings.provider_config)
            for adapter in (XProvider, FacebookProvider, InstagramProvider, LinkedInProvider)
        }
    store = Store(settings)
    for logger in ("httpx", "httpcore"):
        logging.getLogger(logger).setLevel(logging.WARNING)
    access_log = logging.getLogger("uvicorn.access")
    if not any(isinstance(item, SensitiveAccessLogFilter) for item in access_log.filters):
        access_log.addFilter(SensitiveAccessLogFilter())

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store.initialize()
        async with mcp_http.run():
            worker = asyncio.create_task(PublicationWorker(store, providers).run())
            try:
                yield
            finally:
                worker.cancel()
                with suppress(asyncio.CancelledError):
                    await worker

    app = FastAPI(
        title="Octopus", version="0.1.0", lifespan=lifespan,
        description="Conectá las redes de cada proyecto y prepará, confirmá o programá publicaciones.",
    )
    app.state.octopus = Service(store, providers)
    mcp_http = create_http_mcp(app, public_url=settings.public_url, mcp_oauth_settings=settings)
    app.router.routes.append(Route("/mcp", endpoint=mcp_http, name="mcp"))
    if settings.mcp_oauth_project_id is not None:
        app.include_router(mcp_oauth.router)
    app.include_router(oauth.router)
    app.include_router(media.router)
    app.include_router(publications.router)

    @app.get("/health", tags=["Servicio"])
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/v1/projects", status_code=201, tags=["Administración"], dependencies=[Depends(require_admin)])
    def create_project(form: NewProject, service: Octopus) -> dict:
        project_id = uuid4().hex
        api_key = "oct_" + secrets.token_urlsafe(32)
        with service.store.connect(write=True) as conn:
            conn.execute(
                "INSERT INTO projects (id, name, key_hash) VALUES (?, ?, ?)",
                (project_id, form.name, settings.digest("project", api_key)),
            )
        return {"id": project_id, "name": form.name, "api_key": api_key}

    @app.get("/v1/projects", tags=["Administración"], dependencies=[Depends(require_admin)])
    def list_projects(service: Octopus) -> dict:
        with service.store.connect() as conn:
            return {"projects": [dict(row) for row in conn.execute("SELECT id, name FROM projects ORDER BY name")]}

    @app.post("/v1/projects/{project_id}/rotate-key", tags=["Administración"], dependencies=[Depends(require_admin)])
    def rotate_project_key(project_id: str, service: Octopus) -> dict:
        api_key = "oct_" + secrets.token_urlsafe(32)
        with service.store.connect(write=True) as conn:
            row = conn.execute(
                "UPDATE projects SET key_hash=? WHERE id=? RETURNING id, name",
                (settings.digest("project", api_key), project_id),
            ).fetchone()
            if row is None:
                raise HTTPException(404, "Proyecto inexistente.")
        return {"id": row["id"], "name": row["name"], "api_key": api_key}

    @app.get("/v1/capabilities", tags=["Conexiones"])
    def capabilities(project: Project, service: Octopus) -> dict:
        notes = {"instagram": "Las historias requieren una cuenta Business."}
        return {"platforms": [
            {
                "platform": platform, "configured": provider.configured,
                "formats": describe_formats(provider),
                "note": notes.get(platform),
            }
            for platform, provider in service.providers.items()
        ]}

    @app.get("/v1/accounts", tags=["Conexiones"])
    def list_accounts(project: Project, service: Octopus) -> dict:
        with service.store.connect() as conn:
            rows = conn.execute(
                """SELECT id, platform, external_id, name, kind, state, credentials FROM accounts
                   WHERE project_id=? AND state!='disconnected' ORDER BY platform, name""", (project,),
            ).fetchall()
        accounts = []
        for row in rows:
            provider = service.providers.get(row["platform"])
            kind = service.store.account_kind(row)
            formats = {}
            if provider is not None and provider.configured and row["state"] == "connected":
                formats = describe_formats(provider, allow_story=row["platform"] != "instagram" or kind == "business")
            accounts.append({
                "id": row["id"], "platform": row["platform"], "external_id": row["external_id"],
                "name": row["name"], "state": row["state"], "kind": kind, "formats": formats,
            })
        return {"accounts": accounts}

    @app.delete("/v1/accounts/{account_id}", status_code=204, tags=["Conexiones"])
    def disconnect_account(account_id: str, project: Project, service: Octopus) -> Response:
        with service.store.connect(write=True) as conn:
            row = conn.execute(
                "SELECT id FROM accounts WHERE project_id=? AND id=?", (project, account_id),
            ).fetchone()
            if row is None:
                raise HTTPException(404, "Cuenta inexistente.")
            running = conn.execute(
                "SELECT id FROM deliveries WHERE account_id=? AND status='publishing' LIMIT 1", (account_id,),
            ).fetchone()
            if running is not None:
                raise HTTPException(409, "Hay un envío en curso. Desconectá la cuenta cuando termine.")
            conn.execute("UPDATE accounts SET state='disconnected', credentials=NULL WHERE id=?", (account_id,))
            conn.execute(
                """UPDATE deliveries SET status='canceled', next_attempt=NULL, error=NULL, error_message=NULL
                   WHERE account_id=? AND status IN ('draft', 'queued')""", (account_id,),
            )
        return Response(status_code=204)

    return app
