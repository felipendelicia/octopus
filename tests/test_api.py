import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from octopus.app import create_app
from octopus.config import Settings
from octopus.providers.base import Account, Credentials, ProviderError, Result
from octopus.worker import signed_media_url


class PilotProvider:
    platform = "x"
    configured = True

    def __init__(self):
        self.published = []

    def authorization_url(self, redirect_uri, state, verifier):
        return f"https://provider.example/auth?state={state}"

    async def exchange(self, client, code, redirect_uri, verifier):
        assert code == "ok"
        return [Account("42", "Pilot", "profile", Credentials("private-oauth-token"))]

    def validate(self, account_kind, format, text, content_type):
        if format != "post":
            raise ProviderError("unsupported_format", "Solo posts")

    async def publish(self, client, account, content):
        self.published.append((account.external_id, content.text))
        if content.text == "ambiguous":
            raise ProviderError("provider_timeout", "Estado incierto", unknown=True)
        return Result("post-42", "https://provider.example/post/42")


@pytest.fixture
def pilot(tmp_path):
    provider = PilotProvider()
    settings = Settings.from_env(
        {
            "OCTOPUS_ADMIN_KEY": "admin-test-key-" + "a" * 32,
            "OCTOPUS_SECRET_KEY": "a" * 64,
            "OCTOPUS_DATA_DIR": str(tmp_path),
            "OCTOPUS_PUBLIC_URL": "http://localhost:8000",
            "OCTOPUS_WORKER_INTERVAL": "0.02",
        }
    )
    app = create_app(settings, {"x": provider})
    with TestClient(app, base_url="http://localhost:8000") as client:
        yield client, provider, settings


def new_project(client, settings, name):
    response = client.post(
        "/v1/projects", headers={"Authorization": f"Bearer {settings.admin_key}"},
        json={"name": name},
    )
    assert response.status_code == 201, response.text
    return {"Authorization": f"Bearer {response.json()['api_key']}"}


def connect(client, auth):
    flow = client.post("/v1/oauth/x", headers=auth).json()
    start = client.get(flow["authorization_url"], follow_redirects=False)
    assert start.status_code == 303
    state = start.headers["location"].split("state=")[1]
    assert client.get(f"/oauth/x/callback?code=ok&state={state}").status_code == 200
    candidates = client.get(f"/v1/oauth/{flow['id']}", headers=auth).json()["accounts"]
    response = client.post(
        f"/v1/oauth/{flow['id']}/select", headers=auth,
        json={"account_ids": [candidates[0]["external_id"]]},
    )
    assert response.status_code == 200, response.text
    return response.json()["accounts"][0]["id"]


def test_oauth_is_one_time_and_tenant_scoped(pilot):
    client, _, settings = pilot
    first = new_project(client, settings, "A")
    second = new_project(client, settings, "B")
    flow = client.post("/v1/oauth/x", headers=first).json()
    assert client.get(f"/v1/oauth/{flow['id']}", headers=second).status_code == 404
    start = client.get(flow["authorization_url"], follow_redirects=False)
    assert client.get(flow["authorization_url"], follow_redirects=False).status_code == 410
    state = start.headers["location"].split("state=")[1]
    cookie = next(iter(client.cookies.jar))
    client.cookies.clear()
    assert client.get(f"/oauth/x/callback?code=ok&state={state}").status_code == 400
    client.cookies.set(cookie.name, cookie.value, domain=cookie.domain, path=cookie.path)
    assert client.get(f"/oauth/x/callback?code=ok&state={state}").status_code == 200
    assert client.get(f"/oauth/x/callback?code=ok&state={state}").status_code == 400
    assert b"private-oauth-token" not in (settings.data_dir / "octopus.sqlite3").read_bytes()


def test_confirm_is_idempotent_and_draft_cannot_publish(pilot):
    client, provider, settings = pilot
    project = new_project(client, settings, "A")
    other = new_project(client, settings, "B")
    account = connect(client, project)
    target = {"account_id": account, "format": "post", "text": "Hola"}
    request = {"targets": [target]}
    auth = {**project, "Idempotency-Key": "first-publication"}
    draft = client.post("/v1/publications", headers=auth, json=request)
    assert draft.status_code == 201, draft.text
    path = "/v1/publications/" + draft.json()["id"]
    assert draft.json()["deliveries"][0]["status"] == "draft"
    assert client.post("/v1/publications", headers=auth, json=request).json()["id"] == draft.json()["id"]
    assert client.post("/v1/publications", headers=auth, json={"targets": [{**target, "text": "Cambio"}]}).status_code == 409
    assert client.get(path, headers=other).status_code == 404
    assert client.post("/v1/publications", headers={**other, "Idempotency-Key": "first"}, json=request).status_code == 404
    assert not provider.published
    for _ in range(2):
        assert client.post(path + "/confirm", headers=project).status_code == 200
    for _ in range(100):
        publication = client.get(path, headers=project).json()
        if publication["deliveries"][0]["status"] == "published":
            break
        time.sleep(0.02)
    assert publication["deliveries"][0]["external_id"] == "post-42"
    assert provider.published == [("42", "Hola")]


def test_scheduled_publication_waits_and_media_is_private(pilot):
    client, provider, settings = pilot
    project = new_project(client, settings, "A")
    other = new_project(client, settings, "B")
    account = connect(client, project)
    upload = client.post("/v1/media", headers={**project, "Content-Type": "image/jpeg"}, content=b"\xff\xd8\xffimage")
    assert upload.status_code == 201, upload.text
    media = upload.json()["id"]
    assert client.get(f"/v1/media/{media}", headers=other).status_code == 404
    store = client.app.state.octopus.store
    url = signed_media_url(store, media)
    assert client.get(url).content == b"\xff\xd8\xffimage"
    assert client.get(url[:-1] + ("0" if url[-1] != "0" else "1")).status_code == 404
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    draft = client.post("/v1/publications", headers={**project, "Idempotency-Key": "schedule"}, json={
        "targets": [{"account_id": account, "format": "post", "text": "Programado", "media_id": media}],
        "scheduled_at": future,
    })
    assert draft.status_code == 201, draft.text
    status = client.post(f"/v1/publications/{draft.json()['id']}/confirm", headers=project)
    assert status.json()["deliveries"][0]["status"] == "queued"
    assert not provider.published


def test_ambiguous_send_is_never_requeued_by_another_confirmation(pilot):
    client, provider, settings = pilot
    project = new_project(client, settings, "A")
    account = connect(client, project)
    draft = client.post("/v1/publications", headers={**project, "Idempotency-Key": "timeout"}, json={
        "targets": [{"account_id": account, "format": "post", "text": "ambiguous"}],
    }).json()
    path = f"/v1/publications/{draft['id']}"
    assert client.post(path + "/confirm", headers=project).status_code == 200
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        status = client.get(path, headers=project).json()
        if status["status"] == "unknown":
            break
        time.sleep(0.02)
    assert client.post(path + "/confirm", headers=project).json()["status"] == "unknown"
    assert provider.published == [("42", "ambiguous")]


def test_real_app_mounts_mcp_at_exact_project_scoped_endpoint(pilot):
    client, _, settings = pilot
    project = new_project(client, settings, "A")
    account = connect(client, project)
    empty_project = new_project(client, settings, "B")

    def call_tool(auth):
        return client.post("/mcp", follow_redirects=False, headers={
            **auth, "Accept": "application/json, text/event-stream",
        }, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_accounts", "arguments": {}}})

    assert call_tool({}).status_code == 401
    result = call_tool(project)
    assert result.status_code == 200, result.text
    assert result.json()["result"]["structuredContent"]["accounts"][0]["id"] == account
    assert call_tool(empty_project).json()["result"]["structuredContent"]["accounts"] == []
