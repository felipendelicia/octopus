import hashlib
import secrets
import time
from dataclasses import asdict
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field

from octopus.api import Octopus, Project, public_date
from octopus.providers.base import Account, Credentials, ProviderError


router = APIRouter(tags=["Conexiones"])
FLOW_TTL = 15 * 60
BROWSER_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


class Selection(BaseModel):
    account_ids: list[str] = Field(min_length=1, max_length=50)


def callback_path(platform: str) -> str:
    return f"/oauth/{platform}/callback"


def cookie_name(state: str) -> str:
    return "octopus_oauth_" + hashlib.sha256(state.encode()).hexdigest()[:16]


@router.post("/v1/oauth/{platform}", status_code=201)
def start_oauth(platform: str, project: Project, service: Octopus) -> dict:
    provider = service.providers.get(platform)
    if provider is None:
        raise HTTPException(404, "Red desconocida.")
    if not provider.configured:
        raise HTTPException(503, "Configurá primero la aplicación de desarrollador de esta red.")
    store = service.store
    flow_id = uuid4().hex
    ticket = secrets.token_urlsafe(32)
    expires_at = time.time() + FLOW_TTL
    with store.connect(write=True) as conn:
        conn.execute("DELETE FROM oauth_flows WHERE expires_at < ?", (time.time(),))
        conn.execute(
            """INSERT INTO oauth_flows (id, project_id, platform, status, expires_at, ticket_hash)
               VALUES (?, ?, ?, 'new', ?, ?)""",
            (flow_id, project, platform, expires_at, store.settings.digest("oauth-ticket", ticket)),
        )
    return {
        "id": flow_id, "platform": platform, "status": "new", "expires_at": public_date(expires_at),
        "authorization_url": store.settings_url(f"/oauth/{platform}/authorize?ticket={ticket}"),
    }


@router.get("/oauth/{platform}/authorize", include_in_schema=False)
def authorize(platform: str, ticket: str, service: Octopus):
    store = service.store
    provider = service.providers.get(platform)
    if provider is None or not provider.configured or len(ticket) != 43:
        return PlainTextResponse("Este enlace no está disponible.", 410, headers=BROWSER_HEADERS)
    state, browser = (secrets.token_urlsafe(32) for _ in range(2))
    verifier = secrets.token_urlsafe(48)
    with store.connect(write=True) as conn:
        updated = conn.execute(
            """UPDATE oauth_flows SET ticket_hash=NULL, state_hash=?, browser_hash=?, verifier=?, status='authorizing'
               WHERE platform=? AND ticket_hash=? AND status='new' AND expires_at>?""",
            (store.settings.digest("oauth-state", state), store.settings.digest("oauth-browser", browser),
             store.encrypt(verifier), platform, store.settings.digest("oauth-ticket", ticket), time.time()),
        ).rowcount
    if not updated:
        return PlainTextResponse("Este enlace venció o ya se usó.", 410, headers=BROWSER_HEADERS)
    url = provider.authorization_url(store.settings_url(callback_path(platform)), state, verifier)
    response = RedirectResponse(url, status_code=303, headers=BROWSER_HEADERS)
    response.set_cookie(
        cookie_name(state), browser, max_age=FLOW_TTL, secure=store.settings.public_url.startswith("https://"),
        httponly=True, samesite="lax", path=callback_path(platform),
    )
    return response


@router.get("/oauth/{platform}/callback", include_in_schema=False)
async def callback(platform: str, request: Request, service: Octopus, state: str = "", code: str = "", error: str = ""):
    bad = "La autorización no es válida o venció. Iniciá una conexión nueva desde Octopus."
    provider = service.providers.get(platform)
    if provider is None or not provider.configured or len(state) != 43:
        return PlainTextResponse(bad, 400, headers=BROWSER_HEADERS)
    browser = request.cookies.get(cookie_name(state), "")
    if len(browser) != 43:
        return PlainTextResponse(bad, 400, headers=BROWSER_HEADERS)
    store = service.store
    with store.connect(write=True) as conn:
        flow = conn.execute(
            """SELECT id, verifier FROM oauth_flows WHERE platform=? AND state_hash=?
               AND browser_hash=? AND status='authorizing' AND expires_at>?""",
            (platform, store.settings.digest("oauth-state", state), store.settings.digest("oauth-browser", browser), time.time()),
        ).fetchone()
        if flow is None:
            return PlainTextResponse(bad, 400, headers=BROWSER_HEADERS)
        conn.execute(
            "UPDATE oauth_flows SET state_hash=NULL, browser_hash=NULL, verifier=NULL, status='exchanging' WHERE id=?",
            (flow["id"],),
        )
    try:
        if error or not code or len(code) > 8192:
            raise ProviderError("not_authorized", "La autorización fue cancelada o rechazada.")
        verifier = store.decrypt(flow["verifier"])
        async with httpx.AsyncClient(timeout=30, follow_redirects=False, trust_env=False) as client:
            found = await provider.exchange(client, code, store.settings_url(callback_path(platform)), verifier)
        if not found:
            raise ProviderError("no_accounts", "No se encontraron cuentas con permiso para publicar.")
    except ProviderError as exc:
        with store.connect(write=True) as conn:
            conn.execute("UPDATE oauth_flows SET status='failed', error=? WHERE id=?", (str(exc), flow["id"]))
        response = PlainTextResponse(str(exc), 400, headers=BROWSER_HEADERS)
    except Exception:
        message = "La red devolvió una autorización inesperada. Volvé a iniciar la conexión."
        with store.connect(write=True) as conn:
            conn.execute("UPDATE oauth_flows SET status='failed', error=? WHERE id=?", (message, flow["id"]))
        response = PlainTextResponse(message, 502, headers=BROWSER_HEADERS)
    else:
        with store.connect(write=True) as conn:
            conn.execute(
                "UPDATE oauth_flows SET status='ready', candidates=?, expires_at=? WHERE id=?",
                (store.encrypt([asdict(account) for account in found]), time.time() + FLOW_TTL, flow["id"]),
            )
        response = PlainTextResponse(
            "Autorización recibida. Volvé a Octopus o a Dot para elegir qué cuentas vincular.", headers=BROWSER_HEADERS,
        )
    response.delete_cookie(cookie_name(state), path=callback_path(platform))
    return response


def project_flow(conn, project_id: str, flow_id: str):
    row = conn.execute("SELECT * FROM oauth_flows WHERE project_id=? AND id=?", (project_id, flow_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Conexión inexistente.")
    if row["expires_at"] <= time.time():
        raise HTTPException(410, "La conexión venció. Iniciá otra.")
    return row


@router.get("/v1/oauth/{flow_id}")
def oauth_status(flow_id: str, project: Project, service: Octopus) -> dict:
    with service.store.connect() as conn:
        row = project_flow(conn, project, flow_id)
    data = {key: row[key] for key in ("id", "platform", "status", "error")}
    data["expires_at"] = public_date(row["expires_at"])
    data["accounts"] = [
        {key: account[key] for key in ("external_id", "name", "kind")}
        for account in service.store.decrypt(row["candidates"])
    ] if row["candidates"] else []
    return data


@router.post("/v1/oauth/{flow_id}/select")
def select_oauth(flow_id: str, form: Selection, project: Project, service: Octopus) -> dict:
    store = service.store
    with store.connect(write=True) as conn:
        row = project_flow(conn, project, flow_id)
        if row["status"] != "ready":
            raise HTTPException(409, "La conexión no tiene cuentas pendientes de selección.")
        candidates = {entry["external_id"]: entry for entry in store.decrypt(row["candidates"])}
        if set(form.account_ids) - candidates.keys():
            raise HTTPException(422, "Seleccioná cuentas ofrecidas por esta autorización.")
        accounts = []
        for item in dict.fromkeys(form.account_ids):
            entry = candidates[item]
            account = Account(entry["external_id"], entry["name"], entry["kind"], Credentials(**entry["credentials"]))
            accounts.append(store.save_account(conn, project, row["platform"], account, uuid4().hex))
        conn.execute("UPDATE oauth_flows SET status='selected', candidates=NULL WHERE id=?", (flow_id,))
    return {"id": flow_id, "status": "selected", "accounts": accounts}
