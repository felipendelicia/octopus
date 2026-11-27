import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.types import ASGIApp, Receive, Scope, Send

from octopus.providers.base import Provider
from octopus.store import Store


_MCP_SCOPE_KEY = "octopus.mcp_request"
_MCP_SCOPE_VALUE = object()


def mcp_rest_app(app: ASGIApp) -> ASGIApp:
    async def call(scope: Scope, receive: Receive, send: Send) -> None:
        # This marker exists only on in-process requests from the MCP transport.
        await app({**scope, _MCP_SCOPE_KEY: _MCP_SCOPE_VALUE}, receive, send)

    return call


@dataclass(frozen=True)
class Service:
    store: Store
    providers: dict[str, Provider]


def get_service(request: Request) -> Service:
    return request.app.state.octopus


Octopus = Annotated[Service, Depends(get_service)]
Bearer = Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))]


def require_token(auth: Bearer) -> str:
    if auth is None or not auth.credentials or len(auth.credentials) > 512:
        raise HTTPException(401, "Se requiere una clave Bearer válida.", headers={"WWW-Authenticate": "Bearer"})
    return auth.credentials


Token = Annotated[str, Depends(require_token)]


def require_admin(service: Octopus, token: Token) -> None:
    if not secrets.compare_digest(token.encode(), service.store.settings.admin_key.encode()):
        raise HTTPException(403, "Se requiere la clave de administración.")


def require_project(request: Request, service: Octopus, token: Token) -> str:
    settings = service.store.settings
    digest = settings.digest("project", token)
    with service.store.connect() as conn:
        row = conn.execute("SELECT id FROM projects WHERE key_hash=?", (digest,)).fetchone()
    if row is not None:
        return row["id"]
    if settings.mcp_oauth_project_id is not None and request.scope.get(_MCP_SCOPE_KEY) is _MCP_SCOPE_VALUE:
        project_id = service.store.mcp_oauth_project(token)
        if project_id is not None:
            return project_id
    raise HTTPException(401, "Clave de proyecto inválida.", headers={"WWW-Authenticate": "Bearer"})


Project = Annotated[str, Depends(require_project)]


def public_date(value: float | None) -> str | None:
    return datetime.fromtimestamp(value, timezone.utc).isoformat() if value is not None else None
