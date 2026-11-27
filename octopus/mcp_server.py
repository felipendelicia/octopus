import logging
import os
from base64 import b64decode, b64encode
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field, StringConstraints
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from octopus.api import mcp_rest_app
from octopus.config import Settings
from octopus.mcp_oauth import oauth_challenge
from octopus.media import SUPPORTED


JSONObject = dict[str, Any]
ResourceID = Annotated[str, StringConstraints(max_length=128, pattern=r"^[A-Za-z0-9_-]+$")]
Platform = Literal["facebook", "instagram", "linkedin", "x"]
MAX_MCP_MEDIA_BYTES = 5 * 1024 * 1024
MAX_BASE64_CHARS = 4 * ((MAX_MCP_MEDIA_BYTES + 2) // 3)
MAX_MCP_HTTP_BODY_BYTES = 7 * 1024 * 1024


class PublicationTarget(BaseModel):
    account_id: ResourceID
    format: Literal["post", "story", "reel"]
    text: str = ""
    media_id: ResourceID | None = None


def _bearer(headers: Headers) -> str | None:
    parts = headers.get("authorization", "").split()
    if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].isascii() and parts[1].isprintable():
        return parts[1]
    return None


def _api_client(base_url: str, token: str, rest_app: ASGIApp | None) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=rest_app, raise_app_exceptions=False) if rest_app else None
    return httpx.AsyncClient(
        transport=transport,
        base_url=base_url,
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
        trust_env=False,
    )


def _rest_error(response: httpx.Response, token: str) -> str:
    message = f"Octopus API error (HTTP {response.status_code})"
    if response.is_server_error:
        return message
    try:
        body = response.json()
    except ValueError:
        return message
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, list):
        detail = " | ".join(
            issue["msg"] for issue in detail if isinstance(issue, dict) and isinstance(issue.get("msg"), str)
        )
    elif isinstance(detail, dict):
        detail = detail.get("message")
    if isinstance(detail, str) and detail.strip():
        return f"{message}. {detail.replace(token, '[redacted]')}"
    return message


def _server(
    base_url: str,
    *,
    stdio_api_key: str | None = None,
    rest_app: ASGIApp | None = None,
    transport_security: TransportSecuritySettings | None = None,
) -> FastMCP:
    server = FastMCP(
        "Octopus",
        instructions=(
            "Manage social accounts and publications for the authenticated project. "
            "Check capabilities before preparing a publication. Present the draft to the user "
            "and obtain explicit approval before confirming it."
        ),
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        max_request_body_size=MAX_MCP_HTTP_BODY_BYTES,
        log_level="WARNING",
        transport_security=transport_security,
    )

    async def request(
        ctx: Context,
        method: str,
        path: str,
        *,
        payload: JSONObject | None = None,
        content: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> JSONObject:
        token = stdio_api_key
        if token is None:
            incoming = ctx.request_context.request
            if isinstance(incoming, Request):
                token = _bearer(incoming.headers)
        if token is None:
            raise ToolError("A project API key is required.")

        try:
            async with _api_client(base_url, token, rest_app) as client:
                response = await client.request(method, path, json=payload, content=content, headers=extra_headers)
        except (httpx.RequestError, httpx.InvalidURL):
            raise ToolError("Unable to reach the Octopus API.") from None
        if not response.is_success:
            raise ToolError(_rest_error(response, token))
        try:
            result = response.json()
        except ValueError:
            raise ToolError("Octopus returned an invalid JSON response.") from None
        if not isinstance(result, dict):
            raise ToolError("Octopus returned an unexpected response.")
        return result

    read_only = ToolAnnotations(readOnlyHint=True)

    @server.tool(annotations=read_only)
    async def list_capabilities(ctx: Context) -> JSONObject:
        """List supported platforms, formats, and publishing requirements."""
        return await request(ctx, "GET", "/v1/capabilities")

    @server.tool(annotations=read_only)
    async def list_accounts(ctx: Context) -> JSONObject:
        """List the authenticated project's connected social accounts and the formats available for each account."""
        return await request(ctx, "GET", "/v1/accounts")

    @server.tool(annotations=ToolAnnotations(destructiveHint=False))
    async def start_oauth(ctx: Context, platform: Platform) -> JSONObject:
        """Start connecting a social platform and return a link for the user to open in their browser."""
        return await request(ctx, "POST", f"/v1/oauth/{platform}")

    @server.tool(annotations=read_only)
    async def get_oauth(ctx: Context, flow_id: ResourceID) -> JSONObject:
        """Get the connection status and accounts available to select for an OAuth flow."""
        return await request(ctx, "GET", f"/v1/oauth/{flow_id}")

    @server.tool(annotations=ToolAnnotations(destructiveHint=False))
    async def select_oauth_accounts(ctx: Context, flow_id: ResourceID, account_ids: list[str]) -> JSONObject:
        """Connect the accounts the user selected using their external_id values from get_oauth."""
        return await request(ctx, "POST", f"/v1/oauth/{flow_id}/select", payload={"account_ids": account_ids})

    @server.tool(annotations=read_only)
    async def get_media(ctx: Context, media_id: ResourceID) -> JSONObject:
        """Get metadata for a media asset previously uploaded to this project."""
        return await request(ctx, "GET", f"/v1/media/{media_id}")

    @server.tool(annotations=ToolAnnotations(destructiveHint=False, openWorldHint=False))
    async def upload_media(
        ctx: Context,
        content_type: Annotated[str, Field(json_schema_extra={"enum": list(SUPPORTED)})],
        data_base64: Annotated[str, Field(json_schema_extra={"contentEncoding": "base64"})],
    ) -> JSONObject:
        """Upload an attached JPEG, PNG, or MP4 file as standard base64 and return its media ID.

        The file can be up to 5 MiB before encoding. Use POST /v1/media for larger files.
        """
        if content_type not in SUPPORTED:
            raise ToolError("Content type must be image/jpeg, image/png, or video/mp4.")
        size_error = "MCP media uploads are limited to 5 MiB. Use POST /v1/media for larger files."
        if len(data_base64) > MAX_BASE64_CHARS:
            raise ToolError(size_error)
        try:
            encoded = data_base64.encode("ascii")
            content = b64decode(encoded, validate=True)
        except ValueError:
            raise ToolError("Supply the file as standard base64.") from None
        if len(content) > MAX_MCP_MEDIA_BYTES:
            raise ToolError(size_error)
        if not content or b64encode(content) != encoded:
            raise ToolError("Supply a nonempty file as standard base64.")
        return await request(ctx, "POST", "/v1/media", content=content, extra_headers={"Content-Type": content_type})

    @server.tool(annotations=ToolAnnotations(destructiveHint=False, idempotentHint=True, openWorldHint=False))
    async def prepare_publication(
        ctx: Context,
        targets: list[PublicationTarget],
        idempotency_key: Annotated[str, StringConstraints(pattern=r"^[!-~]+$", max_length=128)],
        scheduled_at: str | None = None,
    ) -> JSONObject:
        """Prepare a draft with one entry per account. Use an ISO 8601 schedule with a timezone if needed.

        For Stories, use format="story" and attach a file through media_id. Put all text inside the asset.
        Check list_accounts for the media types and formats available for each account.
        Reuse the idempotency key when retrying the same draft request. Present the result to the user for approval.
        """
        payload: JSONObject = {"targets": [target.model_dump(exclude_none=True) for target in targets]}
        if scheduled_at is not None:
            payload["scheduled_at"] = scheduled_at
        return await request(
            ctx, "POST", "/v1/publications", payload=payload, extra_headers={"Idempotency-Key": idempotency_key}
        )

    @server.tool(annotations=read_only)
    async def list_publications(ctx: Context) -> JSONObject:
        """List up to 100 of the project's most recent publications and their statuses."""
        return await request(ctx, "GET", "/v1/publications")

    @server.tool(annotations=read_only)
    async def get_publication(ctx: Context, publication_id: ResourceID) -> JSONObject:
        """Get a draft or publication and its delivery status for each target account."""
        return await request(ctx, "GET", f"/v1/publications/{publication_id}")

    @server.tool(annotations=ToolAnnotations(destructiveHint=True, idempotentHint=True, openWorldHint=True))
    async def confirm_publication(ctx: Context, publication_id: ResourceID) -> JSONObject:
        """Queue the draft for immediate or scheduled publication. Explicit user approval of the draft is required."""
        return await request(ctx, "POST", f"/v1/publications/{publication_id}/confirm")

    return server


class OctopusHTTPMCP:
    def __init__(self, rest_app: ASGIApp, public_url: str, mcp_oauth_settings: Settings | None = None):
        self._oauth_settings = (
            mcp_oauth_settings if mcp_oauth_settings and mcp_oauth_settings.mcp_oauth_project_id else None
        )
        self._rest_app = mcp_rest_app(rest_app) if self._oauth_settings is not None else rest_app
        self._public_url = public_url.rstrip("/")
        self._http_app: ASGIApp | None = None

    def _challenge(self, *, invalid_token: bool = False) -> str:
        if self._oauth_settings is None:
            return "Bearer"
        return oauth_challenge(self._oauth_settings, invalid_token=invalid_token)

    @asynccontextmanager
    async def run(self) -> AsyncIterator[None]:
        security = TransportSecuritySettings(
            allowed_hosts=[urlsplit(self._public_url).netloc, "127.0.0.1:*", "localhost:*", "[::1]:*"],
            allowed_origins=[self._public_url, "http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
        )
        server = _server(self._public_url, rest_app=self._rest_app, transport_security=security)
        http_app = server.streamable_http_app()
        async with server.session_manager.run():
            self._http_app = http_app
            try:
                yield
            finally:
                self._http_app = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        token = _bearer(Headers(scope=scope))
        http_app = self._http_app
        if http_app is None:
            response = JSONResponse({"detail": "Octopus MCP is unavailable."}, status_code=503)
        elif token is None:
            response = JSONResponse(
                {"detail": "A project API key is required."}, status_code=401,
                headers={"WWW-Authenticate": self._challenge()},
            )
        else:
            async with _api_client(self._public_url, token, self._rest_app) as client:
                check = await client.get("/v1/capabilities")
            if check.is_success:
                await http_app(scope, receive, send)
                return
            if check.status_code in (401, 403):
                response = JSONResponse(
                    {"detail": _rest_error(check, token)},
                    status_code=check.status_code,
                    headers={"WWW-Authenticate": self._challenge(invalid_token=check.status_code == 401)},
                )
            else:
                response = JSONResponse({"detail": "Octopus API is unavailable."}, status_code=502)
        await response(scope, receive, send)


def create_http_mcp(
    rest_app: ASGIApp, *, public_url: str, mcp_oauth_settings: Settings | None = None,
) -> OctopusHTTPMCP:
    """Create the secured ASGI endpoint for /mcp. Run its lifespan in the host app."""
    return OctopusHTTPMCP(rest_app, public_url, mcp_oauth_settings)


def main() -> None:
    api_key = os.environ.get("OCTOPUS_API_KEY", "").strip()
    if not api_key or not api_key.isascii() or not api_key.isprintable() or " " in api_key:
        raise SystemExit("Set OCTOPUS_API_KEY to an Octopus project API key.")
    base_url = os.environ.get("OCTOPUS_API_URL", "http://127.0.0.1:8000")
    invalid_url = "OCTOPUS_API_URL must be an HTTPS origin or an HTTP origin on localhost, 127.0.0.1, or [::1]."
    try:
        origin = urlsplit(base_url)
        port = origin.port
    except ValueError:
        raise SystemExit(invalid_url) from None
    loopback = origin.hostname in {"127.0.0.1", "localhost", "::1"}
    if (
        not origin.hostname or port == 0 or origin.path not in ("", "/")
        or origin.username is not None or origin.password is not None
        or any(char in base_url for char in "?#\\") or any(char.isspace() for char in base_url)
        or (origin.scheme != "https" and not (origin.scheme == "http" and loopback))
    ):
        raise SystemExit(invalid_url)
    for logger in ("httpx", "httpcore", "mcp"):
        logging.getLogger(logger).setLevel(logging.WARNING)
    _server(base_url, stdio_api_key=api_key).run(transport="stdio")
