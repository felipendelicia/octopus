import asyncio
import logging
import os
import shutil
import socket
import subprocess
from base64 import b64encode
from contextlib import asynccontextmanager
from hashlib import sha256

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from starlette.routing import Route

from octopus.mcp_server import create_http_mcp


ORIGIN = "https://octopus.test"
FIRST_KEY = "first-project-private-key"
SECOND_KEY = "second-project-private-key"
MIB = 1024 * 1024


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def rest_app():
    @asynccontextmanager
    async def lifespan(app):
        async with mcp_http.run():
            yield

    app = FastAPI(lifespan=lifespan)
    mcp_http = create_http_mcp(app, public_url=ORIGIN)
    app.router.routes.append(Route("/mcp", endpoint=mcp_http))

    def project(request):
        projects = {f"Bearer {FIRST_KEY}": "first", f"Bearer {SECOND_KEY}": "second"}
        name = projects.get(request.headers.get("authorization"))
        if name is None:
            raise HTTPException(401, "Invalid project API key")
        return name

    @app.get("/v1/capabilities")
    async def capabilities(request: Request):
        project(request)
        return {"platforms": ["instagram"]}

    @app.get("/v1/accounts")
    async def accounts(request: Request):
        return {"accounts": [project(request)]}

    @app.get("/v1/media/{media_id}")
    async def media(request: Request, media_id: str):
        project(request)
        raise HTTPException(404, f"Unknown media ID for {FIRST_KEY}")

    app.state.upload_count = 0

    @app.post("/v1/media", status_code=201)
    async def save_media(request: Request):
        name = project(request)
        data = await request.body()
        app.state.upload_count += 1
        return {
            "id": f"{name}-media",
            "content_type": request.headers["content-type"],
            "size": len(data),
            "sha256": sha256(data).hexdigest(),
        }

    @app.post("/v1/publications", status_code=201)
    async def prepare(request: Request):
        project(request)
        return {
            "id": "draft-id",
            "status": "draft",
            "idempotency_key": request.headers["idempotency-key"],
            **await request.json(),
        }

    @app.post("/v1/publications/{publication_id}/confirm")
    async def confirm(request: Request, publication_id: str):
        project(request)
        return {"id": publication_id, "status": "queued"}

    return app


@asynccontextmanager
async def mcp_session(app, api_key):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        headers={"Authorization": f"Bearer {api_key}"},
    ) as http:
        async with streamable_http_client(f"{ORIGIN}/mcp", http_client=http) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session


@pytest.mark.anyio
async def test_mcp_requires_valid_project_key_before_protocol_handshake(rest_app):
    async with rest_app.router.lifespan_context(rest_app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=rest_app), base_url=ORIGIN) as http:
            missing = await http.post("/mcp", json={})
            invalid = await http.post("/mcp", json={}, headers={"Authorization": "Bearer bad-key"})

    assert missing.status_code == invalid.status_code == 401
    assert missing.headers["www-authenticate"] == invalid.headers["www-authenticate"] == "Bearer"
    assert "bad-key" not in invalid.text


@pytest.mark.anyio
async def test_mcp_rejects_untrusted_browser_origin(rest_app):
    async with rest_app.router.lifespan_context(rest_app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=rest_app), base_url=ORIGIN) as http:
            response = await http.post(
                "/mcp",
                json={},
                headers={
                    "Authorization": f"Bearer {FIRST_KEY}",
                    "Origin": "https://untrusted.test",
                    "Accept": "application/json, text/event-stream",
                },
            )

    assert response.status_code == 403


@pytest.mark.anyio
async def test_mcp_concurrent_sessions_keep_project_credentials_isolated(rest_app):
    async def list_accounts(key):
        async with mcp_session(rest_app, key) as session:
            result = await session.call_tool("list_accounts")
            assert not result.isError
            return result.structuredContent

    async with rest_app.router.lifespan_context(rest_app):
        first, second = await asyncio.gather(list_accounts(FIRST_KEY), list_accounts(SECOND_KEY))

    assert first == {"accounts": ["first"]}
    assert second == {"accounts": ["second"]}


@pytest.mark.anyio
async def test_mcp_rest_lifecycle_can_restart(rest_app):
    for _ in range(2):
        async with rest_app.router.lifespan_context(rest_app):
            async with mcp_session(rest_app, FIRST_KEY) as session:
                result = await session.call_tool("list_capabilities")
                assert result.structuredContent == {"platforms": ["instagram"]}


@pytest.mark.anyio
async def test_mcp_draft_and_confirmation_use_distinct_rest_operations(rest_app):
    target = {"account_id": "account-id", "format": "reel", "text": "Caption", "media_id": "video-id"}
    scheduled_at = "2027-01-15T12:00:00-03:00"
    async with rest_app.router.lifespan_context(rest_app):
        async with mcp_session(rest_app, FIRST_KEY) as session:
            draft = await session.call_tool(
                "prepare_publication", {"targets": [target], "idempotency_key": "request-1", "scheduled_at": scheduled_at}
            )
            assert draft.structuredContent == {
                "id": "draft-id",
                "status": "draft",
                "targets": [target],
                "scheduled_at": scheduled_at,
                "idempotency_key": "request-1",
            }
            confirmation = await session.call_tool("confirm_publication", {"publication_id": "draft-id"})

    assert confirmation.structuredContent == {"id": "draft-id", "status": "queued"}


@pytest.mark.anyio
async def test_mcp_returns_readable_rest_errors(rest_app):
    async with rest_app.router.lifespan_context(rest_app):
        async with mcp_session(rest_app, FIRST_KEY) as session:
            result = await session.call_tool("get_media", {"media_id": "missing"})

    assert result.isError
    assert "Unknown media ID" in result.content[0].text
    assert FIRST_KEY not in result.content[0].text


@pytest.mark.anyio
async def test_mcp_media_upload_forwards_binary_without_logging_its_contents(rest_app, caplog):
    data = b"\x89PNG\r\n\x1a\nmedia-payload"
    encoded = b64encode(data).decode("ascii")
    with caplog.at_level(logging.DEBUG):
        async with rest_app.router.lifespan_context(rest_app):
            async with mcp_session(rest_app, SECOND_KEY) as session:
                result = await session.call_tool("upload_media", {"content_type": "image/png", "data_base64": encoded})

    assert result.structuredContent == {
        "id": "second-media", "content_type": "image/png", "size": len(data), "sha256": sha256(data).hexdigest(),
    }
    assert not any(encoded in record.getMessage() for record in caplog.records if record.name.startswith("mcp.server."))


@pytest.mark.anyio
async def test_mcp_accepts_five_mib_and_rejects_one_byte_more(rest_app):
    data = b"\xff\xd8\xff" + bytes(5 * MIB - 3)
    async with rest_app.router.lifespan_context(rest_app):
        async with mcp_session(rest_app, FIRST_KEY) as session:
            accepted = await session.call_tool(
                "upload_media", {"content_type": "image/jpeg", "data_base64": b64encode(data).decode("ascii")}
            )
            rejected = await session.call_tool(
                "upload_media", {"content_type": "image/jpeg", "data_base64": b64encode(data + b"x").decode("ascii")}
            )

    assert accepted.structuredContent["size"] == 5 * MIB
    assert rejected.isError
    assert "5 MiB" in rejected.content[0].text
    assert rest_app.state.upload_count == 1


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("content_type", "encoded"),
    [("image/jpeg", "YQ==\n"), ("image/jpeg", "YR=="), ("image/jpeg", ""), ("application/pdf", "YQ==")],
)
async def test_mcp_media_upload_rejects_invalid_input_without_posting(rest_app, content_type, encoded):
    async with rest_app.router.lifespan_context(rest_app):
        async with mcp_session(rest_app, FIRST_KEY) as session:
            result = await session.call_tool("upload_media", {"content_type": content_type, "data_base64": encoded})

    assert result.isError
    assert rest_app.state.upload_count == 0


@pytest.mark.anyio
async def test_mcp_http_rejects_oversized_envelopes(rest_app):
    async with rest_app.router.lifespan_context(rest_app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=rest_app), base_url=ORIGIN) as http:
            response = await http.post(
                "/mcp",
                content=b" " * (7 * MIB + 1),
                headers={
                    "Authorization": f"Bearer {FIRST_KEY}",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
            )

    assert response.status_code == 413


@pytest.mark.anyio
async def test_stdio_entrypoint_uses_the_configured_rest_url_and_project_key(rest_app, tmp_path):
    command = shutil.which("octopus-mcp")
    assert command is not None
    server = uvicorn.Server(uvicorn.Config(rest_app, lifespan="off", log_level="error"))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        task = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    await asyncio.sleep(0.01)
                params = StdioServerParameters(
                    command=command,
                    env={"OCTOPUS_API_URL": f"http://127.0.0.1:{port}", "OCTOPUS_API_KEY": SECOND_KEY},
                )
                with (tmp_path / "stdio-stderr.log").open("w+") as stderr:
                    async with stdio_client(params, errlog=stderr) as (read, write):
                        async with ClientSession(read, write) as session:
                            await session.initialize()
                            result = await session.call_tool("list_accounts")
                    stderr.seek(0)
                    log = stderr.read()
        finally:
            server.should_exit = True
            await task

    assert not result.isError
    assert result.structuredContent == {"accounts": ["second"]}
    assert "/v1/accounts" not in log
    assert SECOND_KEY not in log


@pytest.mark.parametrize("url", [
    "http://octopus.test",
    "https://user:secret@octopus.test",
    "https://octopus.test/hidden",
    "https://octopus.test?secret=value",
    "https://octopus.test#fragment",
])
def test_stdio_entrypoint_rejects_unsafe_api_urls(url):
    proc = subprocess.run(
        ["octopus-mcp"],
        env={**os.environ, "OCTOPUS_API_URL": url, "OCTOPUS_API_KEY": FIRST_KEY},
        input="",
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert proc.returncode == 1
    assert "OCTOPUS_API_URL" in proc.stderr
    assert "secret" not in proc.stdout + proc.stderr
    assert FIRST_KEY not in proc.stdout + proc.stderr
