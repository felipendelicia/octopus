"""Project-scoped OAuth for ChatGPT's remote Octopus MCP connection."""

import base64
import hashlib
import json
import re
import secrets
import time
from html import escape
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from octopus.config import Settings
from octopus.store import MCP_OAUTH_SCOPE, Store


router = APIRouter(include_in_schema=False)
RESOURCE_PATH = "/mcp"
RESOURCE_METADATA = "/.well-known/oauth-protected-resource/mcp"
AUTHORIZE_PATH = "/oauth/authorize"
TOKEN_PATH = "/oauth/token"
REGISTER_PATH = "/oauth/register"
CONNECTION_COOKIE = "__Host-octopus-mcp"
CALLBACK = re.compile(r"https://chatgpt\.com/(?:connector_platform_oauth_redirect|connector/oauth/[A-Za-z0-9_-]{1,128})")
CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")
STATE = re.compile(r"[\x20-\x7e]{1,1024}")
AUTH_METHODS = ["none", "client_secret_basic", "client_secret_post"]
GRANT_TYPES = ["authorization_code", "refresh_token"]
CONSENT_TTL = 10 * 60
CODE_TTL = 2 * 60
ACCESS_TTL = 60 * 60
REFRESH_TTL = 30 * 24 * 60 * 60
REFRESH_RETRY_GRACE = 5
MAX_BODY = 16 * 1024
NO_CACHE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
BROWSER_HEADERS = {
    **NO_CACHE,
    "Content-Security-Policy": (
        "default-src 'none'; form-action 'self' https://chatgpt.com/connector_platform_oauth_redirect "
        "https://chatgpt.com/connector/oauth/; frame-ancestors 'none'; base-uri 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


def _store(request: Request) -> Store:
    return request.app.state.octopus.store


def _enabled(store: Store) -> bool:
    return bool(store.settings.mcp_oauth_project_id and store.settings.public_url.startswith("https://"))


def oauth_challenge(settings: Settings, invalid_token: bool = False) -> str:
    challenge = f'Bearer resource_metadata="{settings.public_url}{RESOURCE_METADATA}", scope="{MCP_OAUTH_SCOPE}"'
    return challenge + ', error="invalid_token"' if invalid_token else challenge


def _error(error: str, status: int = 400, *, basic: bool = False) -> JSONResponse:
    headers = NO_CACHE | ({"WWW-Authenticate": 'Basic realm="Octopus MCP"'} if basic else {})
    return JSONResponse({"error": error}, status_code=status, headers=headers)


def _single_values(pairs: list[tuple[str, str]]) -> dict[str, str]:
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate parameter")
    return values


async def _body(request: Request, media_type: str) -> bytes:
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != media_type:
        raise ValueError("Unsupported content type")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY:
            raise ValueError("Request body exceeded limit")
        body.extend(chunk)
    return bytes(body)


async def _form(request: Request) -> dict[str, str]:
    body = await _body(request, "application/x-www-form-urlencoded")
    return _single_values(parse_qsl(body.decode(), keep_blank_values=True, errors="strict", max_num_fields=32))


@router.get(RESOURCE_METADATA)
@router.get("/.well-known/oauth-protected-resource")
def protected_resource(request: Request) -> Response:
    store = _store(request)
    if not _enabled(store):
        return _error("not_found", 404)
    return JSONResponse({
        "resource": store.settings_url(RESOURCE_PATH),
        "authorization_servers": [store.settings.public_url],
        "scopes_supported": [MCP_OAUTH_SCOPE],
        "bearer_methods_supported": ["header"],
    })


@router.get("/.well-known/oauth-authorization-server")
def authorization_metadata(request: Request) -> Response:
    store = _store(request)
    if not _enabled(store):
        return _error("not_found", 404)
    return JSONResponse({
        "issuer": store.settings.public_url,
        "authorization_endpoint": store.settings_url(AUTHORIZE_PATH),
        "token_endpoint": store.settings_url(TOKEN_PATH),
        "registration_endpoint": store.settings_url(REGISTER_PATH),
        "response_types_supported": ["code"],
        "grant_types_supported": GRANT_TYPES,
        "scopes_supported": [MCP_OAUTH_SCOPE],
        "token_endpoint_auth_methods_supported": AUTH_METHODS,
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": True,
    })


def _register(store: Store, metadata: dict) -> Response:
    redirects = metadata.get("redirect_uris")
    if not isinstance(redirects, list) or not 1 <= len(redirects) <= 5 or not all(
        isinstance(uri, str) and CALLBACK.fullmatch(uri) for uri in redirects
    ) or len(set(redirects)) != len(redirects):
        return _error("invalid_redirect_uri")
    auth_method = metadata.get("token_endpoint_auth_method", "client_secret_basic")
    response_types = metadata.get("response_types", ["code"])
    grant_types = metadata.get("grant_types", GRANT_TYPES)
    if (
        auth_method not in AUTH_METHODS or response_types != ["code"]
        or not isinstance(grant_types, list) or not 1 <= len(grant_types) <= len(GRANT_TYPES)
        or "authorization_code" not in grant_types or any(grant not in GRANT_TYPES for grant in grant_types)
        or len(set(grant_types)) != len(grant_types) or metadata.get("scope", MCP_OAUTH_SCOPE) != MCP_OAUTH_SCOPE
    ):
        return _error("invalid_client_metadata")
    client_id = "mcp_client_" + secrets.token_urlsafe(24)
    secret = secrets.token_urlsafe(32) if auth_method != "none" else None
    secret_hash = store.settings.digest("mcp-client-secret", secret) if secret else None
    with store.connect(write=True) as conn:
        conn.execute(
            """INSERT INTO mcp_oauth_clients (id, redirect_uris, auth_method, secret_hash, can_refresh)
               VALUES (?, ?, ?, ?, ?)""",
            (client_id, json.dumps(redirects), auth_method, secret_hash, "refresh_token" in grant_types),
        )
    result = {
        "client_id": client_id, "client_id_issued_at": int(time.time()), "redirect_uris": redirects,
        "token_endpoint_auth_method": auth_method, "grant_types": grant_types,
        "response_types": response_types, "scope": MCP_OAUTH_SCOPE,
    }
    if secret:
        result.update(client_secret=secret, client_secret_expires_at=0)
    return JSONResponse(result, status_code=201, headers=NO_CACHE)


@router.post(REGISTER_PATH)
async def register(request: Request) -> Response:
    store = _store(request)
    if not _enabled(store):
        return _error("not_found", 404)
    try:
        metadata = json.loads(await _body(request, "application/json"), object_pairs_hook=_single_values)
    except (ValueError, RecursionError):
        return _error("invalid_client_metadata")
    if not isinstance(metadata, dict):
        return _error("invalid_client_metadata")
    return await run_in_threadpool(_register, store, metadata)


def _redirect(store: Store, redirect_uri: str, state: str, **parameters: str) -> RedirectResponse:
    parameters.update(state=state, iss=store.settings.public_url)
    return RedirectResponse(f"{redirect_uri}?{urlencode(parameters)}", status_code=303, headers=BROWSER_HEADERS)


def _bad_consent(status: int = 400) -> PlainTextResponse:
    return PlainTextResponse(
        "La solicitud de conexión no está disponible. Volvé a iniciarla desde ChatGPT.",
        status_code=status, headers=BROWSER_HEADERS,
    )


def _is_public_origin(store: Store, origin: str) -> bool:
    expected = urlsplit(store.settings.public_url)
    try:
        actual = urlsplit(origin)
        return (
            actual.scheme == "https" and actual.hostname == expected.hostname
            and (actual.port or 443) == (expected.port or 443)
            and not (actual.path or actual.query or actual.fragment or actual.username or actual.password)
        )
    except ValueError:
        return False


def _consent_form(project_name: str, csrf_token: str, *, invalid_key: bool = False) -> HTMLResponse:
    error = '<p role="alert">La clave de proyecto no es válida.</p>' if invalid_key else ""
    return HTMLResponse(f"""<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Conectar Octopus con ChatGPT</title></head>
<body><main>
<h1>Conectar Octopus con ChatGPT</h1>
<p>ChatGPT podrá consultar las cuentas conectadas y preparar, confirmar o programar publicaciones
para el proyecto <strong>{escape(project_name)}</strong>.</p>
{error}
<form action="{AUTHORIZE_PATH}" method="post" autocomplete="off">
<input type="hidden" name="csrf_token" value="{csrf_token}">
<label for="project-key">Clave de API de Octopus del proyecto</label>
<input id="project-key" name="project_key" type="password" required maxlength="512" autocomplete="off">
<button type="submit" name="decision" value="allow">Autorizar</button>
<button type="submit" name="decision" value="deny" formnovalidate>Cancelar</button>
</form>
</main></body></html>""", status_code=403 if invalid_key else 200, headers=BROWSER_HEADERS | {"Referrer-Policy": "origin"})


@router.get(AUTHORIZE_PATH)
def authorize(request: Request) -> Response:
    store = _store(request)
    if not _enabled(store) or not _is_public_origin(store, f"{request.url.scheme}://{request.url.netloc}"):
        return _bad_consent(404)
    if len(request.scope["query_string"]) > MAX_BODY:
        return _bad_consent()
    try:
        parameters = _single_values(request.query_params.multi_items())
    except ValueError:
        return _bad_consent()
    client_id = parameters.get("client_id", "")
    redirect_uri = parameters.get("redirect_uri", "")
    state = parameters.get("state", "")
    if not CALLBACK.fullmatch(redirect_uri) or not STATE.fullmatch(state):
        return _bad_consent()
    with store.connect() as conn:
        client = conn.execute("SELECT redirect_uris FROM mcp_oauth_clients WHERE id=?", (client_id,)).fetchone()
        if not client or redirect_uri not in json.loads(client["redirect_uris"]):
            return _bad_consent()
    challenge = parameters.get("code_challenge", "")
    resource = store.settings_url(RESOURCE_PATH)
    error = None
    if parameters.get("response_type") != "code":
        error = "unsupported_response_type"
    elif parameters.get("resource") != resource:
        error = "invalid_target"
    elif parameters.get("scope", MCP_OAUTH_SCOPE) != MCP_OAUTH_SCOPE:
        error = "invalid_scope"
    elif parameters.get("code_challenge_method") != "S256" or not CHALLENGE.fullmatch(challenge):
        error = "invalid_request"
    if error:
        return _redirect(store, redirect_uri, state, error=error)

    browser = request.cookies.get(CONNECTION_COOKIE, "")
    if not CHALLENGE.fullmatch(browser):
        browser = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    state_hash = store.settings.digest("mcp-state", state)
    csrf_hash = store.settings.digest("mcp-csrf", csrf_token)
    browser_hash = store.settings.digest("mcp-browser", browser)
    project_id = store.settings.mcp_oauth_project_id
    now = time.time()
    with store.connect(write=True) as conn:
        project = conn.execute("SELECT name FROM projects WHERE id=?", (project_id,)).fetchone()
        if not project:
            return _redirect(store, redirect_uri, state, error="temporarily_unavailable")
        conn.execute("DELETE FROM mcp_oauth_requests WHERE expires_at<=?", (now,))
        saved = conn.execute(
            """INSERT INTO mcp_oauth_requests
                   (client_id, state_hash, state, csrf_hash, browser_hash, expires_at, project_id, redirect_uri,
                    resource, challenge) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(client_id, state_hash) DO UPDATE SET csrf_hash=excluded.csrf_hash
                   WHERE mcp_oauth_requests.csrf_hash IS NOT NULL
                     AND mcp_oauth_requests.browser_hash=excluded.browser_hash
                     AND mcp_oauth_requests.project_id=excluded.project_id
                     AND mcp_oauth_requests.redirect_uri=excluded.redirect_uri
                     AND mcp_oauth_requests.resource=excluded.resource
                     AND mcp_oauth_requests.challenge=excluded.challenge""",
            (client_id, state_hash, store.encrypt(state), csrf_hash, browser_hash,
             now + CONSENT_TTL, project_id, redirect_uri, resource, challenge),
        ).rowcount
    if not saved:
        return _redirect(store, redirect_uri, state, error="invalid_request")
    response = _consent_form(project["name"], csrf_token)
    response.set_cookie(CONNECTION_COOKIE, browser, max_age=CONSENT_TTL, secure=True, httponly=True, samesite="strict")
    return response


def _complete_consent(store: Store, browser: str, form: dict[str, str]) -> Response:
    csrf_token = form.get("csrf_token", "")
    decision = form.get("decision", "allow")
    project_key = form.get("project_key", "")
    if not CHALLENGE.fullmatch(browser) or not CHALLENGE.fullmatch(csrf_token) or decision not in {"allow", "deny"}:
        return _bad_consent()
    with store.connect(write=True) as conn:
        pending = conn.execute(
            """SELECT r.*, p.name, p.key_hash FROM mcp_oauth_requests r JOIN projects p ON p.id=r.project_id
               WHERE r.csrf_hash=? AND r.browser_hash=? AND r.expires_at>? AND r.project_id=? AND r.resource=?""",
            (store.settings.digest("mcp-csrf", csrf_token), store.settings.digest("mcp-browser", browser),
             time.time(), store.settings.mcp_oauth_project_id, store.settings_url(RESOURCE_PATH)),
        ).fetchone()
        if not pending:
            return _bad_consent()
        if decision == "allow" and (not 1 <= len(project_key) <= 512 or not secrets.compare_digest(
            store.settings.digest("project", project_key), pending["key_hash"],
        )):
            return _consent_form(pending["name"], csrf_token, invalid_key=True)
        conn.execute(
            "UPDATE mcp_oauth_requests SET csrf_hash=NULL, browser_hash=NULL WHERE client_id=? AND state_hash=?",
            (pending["client_id"], pending["state_hash"]),
        )
        result = {"error": "access_denied"}
        if decision == "allow":
            code = secrets.token_urlsafe(32)
            now = time.time()
            conn.execute("DELETE FROM mcp_oauth_codes WHERE expires_at<=?", (now,))
            conn.execute(
                """INSERT INTO mcp_oauth_codes (code_hash, client_id, project_id, project_key_hash,
                       redirect_uri, resource, challenge, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (store.settings.digest("mcp-code", code), pending["client_id"], pending["project_id"],
                 pending["key_hash"], pending["redirect_uri"], pending["resource"], pending["challenge"], now + CODE_TTL),
            )
            result = {"code": code}
        state = store.decrypt(pending["state"])
    return _redirect(store, pending["redirect_uri"], state, **result)


@router.post(AUTHORIZE_PATH)
async def complete_consent(request: Request) -> Response:
    store = _store(request)
    if not _enabled(store) or not _is_public_origin(store, f"{request.url.scheme}://{request.url.netloc}"):
        return _bad_consent(404)
    origin = request.headers.get("origin")
    if (origin is not None and not _is_public_origin(store, origin)) or request.headers.get(
        "sec-fetch-site", "same-origin",
    ) != "same-origin":
        return _bad_consent(403)
    try:
        form = await _form(request)
    except ValueError:
        return _bad_consent()
    return await run_in_threadpool(_complete_consent, store, request.cookies.get(CONNECTION_COOKIE, ""), form)


def _client_credentials(form: dict[str, str], authorization: str | None) -> tuple[str, str, str]:
    client_id = form.get("client_id", "")
    if authorization is None:
        if "client_secret" in form:
            return "client_secret_post", client_id, form["client_secret"]
        return "none", client_id, ""
    scheme, _, encoded = authorization.partition(" ")
    if scheme.lower() != "basic" or len(encoded) > 1024 or "client_secret" in form:
        raise ValueError("Invalid authorization")
    decoded_id, separator, secret = base64.b64decode(encoded, validate=True).decode().partition(":")
    decoded_id = unquote_plus(decoded_id, errors="strict")
    if not separator or (client_id and client_id != decoded_id):
        raise ValueError("Invalid authorization")
    return "client_secret_basic", decoded_id, unquote_plus(secret, errors="strict")


def _token_response(access_token: str, refresh_token: str | None) -> JSONResponse:
    result = {"access_token": access_token, "token_type": "Bearer", "expires_in": ACCESS_TTL, "scope": MCP_OAUTH_SCOPE}
    if refresh_token is not None:
        result["refresh_token"] = refresh_token
    return JSONResponse(result, headers=NO_CACHE)


def _exchange_code(store: Store, client, form: dict[str, str], resource: str) -> Response:
    code = form.get("code", "")
    verifier = form.get("code_verifier", "")
    if not CHALLENGE.fullmatch(code) or not VERIFIER.fullmatch(verifier):
        return _error("invalid_grant")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    code_hash = store.settings.digest("mcp-code", code)
    access_token = "mcp_at_" + secrets.token_urlsafe(32)
    refresh_token = "mcp_rt_" + secrets.token_urlsafe(32) if client["can_refresh"] else None
    access_hash = store.settings.digest("mcp-access", access_token)
    refresh_hash = store.settings.digest("mcp-refresh", refresh_token) if refresh_token else None
    with store.connect(write=True) as conn:
        now = time.time()
        grant = conn.execute(
            """SELECT c.project_id, c.project_key_hash, c.challenge FROM mcp_oauth_codes c
               JOIN projects p ON p.id=c.project_id WHERE c.code_hash=? AND c.client_id=? AND c.redirect_uri=?
                 AND c.project_id=? AND c.resource=? AND c.project_key_hash=p.key_hash AND c.expires_at>?""",
            (code_hash, client["id"], form.get("redirect_uri", ""),
             store.settings.mcp_oauth_project_id, resource, now),
        ).fetchone()
        if not grant or not secrets.compare_digest(grant["challenge"], challenge):
            return _error("invalid_grant")
        conn.execute("DELETE FROM mcp_oauth_codes WHERE code_hash=?", (code_hash,))
        conn.execute("DELETE FROM mcp_oauth_sessions WHERE access_expires_at<=? AND refresh_expires_at<=?", (now, now))
        conn.execute(
            """INSERT INTO mcp_oauth_sessions (id, client_id, project_id, project_key_hash, resource, scope,
                   access_hash, access_expires_at, refresh_hash, refresh_expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (secrets.token_urlsafe(24), client["id"], grant["project_id"], grant["project_key_hash"], resource,
             MCP_OAUTH_SCOPE, access_hash, now + ACCESS_TTL, refresh_hash, now + REFRESH_TTL if refresh_hash else 0),
        )
    return _token_response(access_token, refresh_token)


def _refresh(store: Store, client, form: dict[str, str], resource: str) -> Response:
    old_token = form.get("refresh_token", "")
    if not client["can_refresh"]:
        return _error("unauthorized_client")
    if not old_token.startswith("mcp_rt_") or len(old_token) != 50:
        return _error("invalid_grant")
    old_hash = store.settings.digest("mcp-refresh", old_token)
    access_token = "mcp_at_" + secrets.token_urlsafe(32)
    refresh_token = "mcp_rt_" + secrets.token_urlsafe(32)
    access_hash = store.settings.digest("mcp-access", access_token)
    refresh_hash = store.settings.digest("mcp-refresh", refresh_token)
    with store.connect(write=True) as conn:
        now = time.time()
        binding = (client["id"], store.settings.mcp_oauth_project_id, resource, MCP_OAUTH_SCOPE, now)
        updated = conn.execute(
            """UPDATE mcp_oauth_sessions SET access_hash=?, access_expires_at=?, refresh_hash=?
               WHERE refresh_hash=? AND client_id=? AND project_id=? AND resource=? AND scope=? AND refresh_expires_at>?
                 AND project_key_hash=(SELECT key_hash FROM projects WHERE id=mcp_oauth_sessions.project_id)
               RETURNING id""",
            (access_hash, now + ACCESS_TTL, refresh_hash, old_hash, *binding),
        ).fetchone()
        if not updated:
            # In-flight duplicates can already have been sent by the same client.
            # Later replay of a spent token revokes the session, as its holder is unknown.
            conn.execute(
                """DELETE FROM mcp_oauth_sessions WHERE client_id=? AND project_id=? AND resource=? AND scope=?
                   AND refresh_expires_at>? AND id=(SELECT session_id FROM mcp_oauth_spent_refresh
                                                    WHERE token_hash=? AND rotated_at<=?)""",
                (*binding, old_hash, now - REFRESH_RETRY_GRACE),
            )
            return _error("invalid_grant")
        conn.execute(
            "INSERT INTO mcp_oauth_spent_refresh (token_hash, session_id, rotated_at) VALUES (?, ?, ?)",
            (old_hash, updated["id"], now),
        )
    return _token_response(access_token, refresh_token)


def _token(store: Store, form: dict[str, str], authorization: str | None) -> Response:
    uses_basic = authorization is not None and authorization.lower().startswith("basic ")
    try:
        method, client_id, secret = _client_credentials(form, authorization)
    except ValueError:
        return _error("invalid_client", 401, basic=uses_basic)
    with store.connect() as conn:
        client = conn.execute("SELECT * FROM mcp_oauth_clients WHERE id=?", (client_id,)).fetchone()
    if not client or client["auth_method"] != method or (method != "none" and not secrets.compare_digest(
        store.settings.digest("mcp-client-secret", secret), client["secret_hash"],
    )):
        return _error("invalid_client", 401, basic=uses_basic)
    if form.get("scope", MCP_OAUTH_SCOPE) != MCP_OAUTH_SCOPE:
        return _error("invalid_scope")
    expected_resource = store.settings_url(RESOURCE_PATH)
    if form.get("grant_type") == "authorization_code":
        if form.get("resource") != expected_resource:
            return _error("invalid_target")
        return _exchange_code(store, client, form, expected_resource)
    if form.get("grant_type") == "refresh_token":
        if form.get("resource", expected_resource) != expected_resource:
            return _error("invalid_target")
        return _refresh(store, client, form, expected_resource)
    return _error("unsupported_grant_type")


@router.post(TOKEN_PATH)
async def token(request: Request) -> Response:
    store = _store(request)
    if not _enabled(store):
        return _error("not_found", 404)
    authorization = request.headers.getlist("authorization")
    if len(authorization) > 1:
        return _error("invalid_request")
    try:
        form = await _form(request)
    except ValueError:
        return _error("invalid_request")
    return await run_in_threadpool(_token, store, form, authorization[0] if authorization else None)
