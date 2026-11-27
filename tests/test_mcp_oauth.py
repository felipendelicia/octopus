from base64 import urlsafe_b64encode
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from octopus.app import create_app
from octopus.config import Settings


ORIGIN = "https://octopus.test"
RESOURCE = f"{ORIGIN}/mcp"
RESOURCE_METADATA = "/.well-known/oauth-protected-resource/mcp"
SERVER_METADATA = "/.well-known/oauth-authorization-server"
CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
CONNECTOR_CALLBACK = "https://chatgpt.com/connector/oauth/octopus-test"
ADMIN_KEY = "test-admin-key-" + "a" * 32
DEFAULT_STATE = "client-state"
VERIFIER = "test-verifier-" + "v" * 43
CHALLENGE = urlsafe_b64encode(sha256(VERIFIER.encode()).digest()).decode().rstrip("=")


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def create_project(client, name):
    response = client.post("/v1/projects", headers=bearer(ADMIN_KEY), json={"name": name})
    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture
def octopus_env(tmp_path):
    return {
        "OCTOPUS_ADMIN_KEY": ADMIN_KEY,
        "OCTOPUS_SECRET_KEY": "a" * 64,
        "OCTOPUS_DATA_DIR": str(tmp_path),
        "OCTOPUS_PUBLIC_URL": ORIGIN,
    }


@pytest.fixture
def oauth(octopus_env):
    with TestClient(create_app(Settings.from_env(octopus_env), {}), base_url=ORIGIN) as setup:
        selected = create_project(setup, "Selected project")
        other = create_project(setup, "Other project")
    settings = Settings.from_env({**octopus_env, "OCTOPUS_MCP_OAUTH_PROJECT_ID": selected["id"]})
    with TestClient(create_app(settings, {}), base_url=ORIGIN, follow_redirects=False) as client:
        yield client, selected, other


def register(client, **overrides):
    return client.post("/oauth/register", json={
        "redirect_uris": [CALLBACK],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        **overrides,
    })


def register_public_client(client):
    response = register(client)
    assert response.status_code == 201, response.text
    return response.json()["client_id"]


def authorize(client, client_id, **overrides):
    return client.get("/oauth/authorize", params={
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": CALLBACK,
        "resource": RESOURCE,
        "scope": "mcp",
        "state": DEFAULT_STATE,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        **overrides,
    })


class FormInputs(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.inputs = {}
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "input" and "name" in fields:
            self.inputs[fields["name"]] = fields


def start_consent(client, client_id):
    state = token_urlsafe(16)
    response = authorize(client, client_id, state=state)
    assert response.status_code == 200, response.text
    return response, FormInputs(response.text).inputs, state


def submit_consent(client, csrf_token, project_key, *, origin=ORIGIN, decision="allow"):
    return client.post(
        "/oauth/authorize",
        headers={"Origin": origin},
        data={"csrf_token": csrf_token, "project_key": project_key, "decision": decision},
    )


def redirect_parameters(response, state=DEFAULT_STATE):
    assert response.status_code == 303, response.text
    assert response.headers["referrer-policy"] == "no-referrer"
    target = urlsplit(response.headers["location"])
    assert response.headers["location"].partition("?")[0] == CALLBACK
    assert not target.fragment
    params = parse_qs(target.query)
    assert params["state"] == [state]
    assert params["iss"] == [ORIGIN]
    return params


def authorization_code(client, client_id, key):
    _, inputs, state = start_consent(client, client_id)
    response = submit_consent(client, inputs["csrf_token"]["value"], key)
    return redirect_parameters(response, state)["code"][0]


def exchange_code(client, client_id, code, *, auth=None, **overrides):
    fields = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": CALLBACK,
        "resource": RESOURCE,
        "code_verifier": VERIFIER,
        **overrides,
    }
    if client_id is not None:
        fields["client_id"] = client_id
    return client.post("/oauth/token", data=fields, auth=auth)


def refresh(client, client_id, token, **overrides):
    return client.post("/oauth/token", data={
        "grant_type": "refresh_token",
        "client_id": client_id,
        "refresh_token": token,
        **overrides,
    })


def issue_tokens(client, client_id, key):
    response = exchange_code(client, client_id, authorization_code(client, client_id, key))
    assert response.status_code == 200, response.text
    return response.json()


def mcp_request(client, token, method, params):
    return client.post(
        "/mcp",
        headers={
            **bearer(token),
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
    )


def get_mcp_media(client, token, media_id):
    return mcp_request(client, token, "tools/call", {
        "name": "get_media", "arguments": {"media_id": media_id},
    })


def upload_media(client, key):
    response = client.post(
        "/v1/media",
        headers={**bearer(key), "Content-Type": "image/jpeg"},
        content=b"\xff\xd8\xfftest-jpeg",
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_oauth_discovery_is_opt_in(octopus_env):
    with TestClient(create_app(Settings.from_env(octopus_env), {}), base_url=ORIGIN) as client:
        assert client.get(RESOURCE_METADATA).status_code == 404
        assert client.get(SERVER_METADATA).status_code == 404
        assert register(client).status_code == 404
        assert client.post("/mcp", json={}).headers["www-authenticate"] == "Bearer"


def test_oauth_discovery_advertises_the_protected_mcp_resource(oauth):
    client, _, _ = oauth
    for headers in ({}, bearer("invalid-token")):
        unauthorized = client.post("/mcp", headers=headers, json={})
        assert unauthorized.status_code == 401
        challenge = unauthorized.headers["www-authenticate"]
        assert challenge.startswith("Bearer ")
        assert f'resource_metadata="{ORIGIN}{RESOURCE_METADATA}"' in challenge

    response = client.get(RESOURCE_METADATA)
    assert response.status_code == 200, response.text
    metadata = response.json()
    assert metadata["resource"] == RESOURCE
    assert metadata["authorization_servers"] == [ORIGIN]
    assert "header" in metadata["bearer_methods_supported"]
    assert "mcp" in metadata["scopes_supported"]

    response = client.get(SERVER_METADATA)
    assert response.status_code == 200, response.text
    metadata = response.json()
    assert metadata["issuer"] == ORIGIN
    assert metadata["authorization_endpoint"] == f"{ORIGIN}/oauth/authorize"
    assert metadata["token_endpoint"] == f"{ORIGIN}/oauth/token"
    assert metadata["registration_endpoint"] == f"{ORIGIN}/oauth/register"
    assert set(metadata["grant_types_supported"]) == {"authorization_code", "refresh_token"}
    assert metadata["code_challenge_methods_supported"] == ["S256"]


@pytest.mark.parametrize("redirect_uri", [
    "https://example.test/connector/oauth/octopus-test",
    "https://chatgpt.com.example.test/connector/oauth/octopus-test",
    "http://chatgpt.com/connector/oauth/octopus-test",
    "https://chatgpt.com/unrelated/path",
    "https://chatgpt.com/connector/oauth/octopus-test?next=https://example.test",
])
def test_dynamic_registration_rejects_unapproved_callbacks(oauth, redirect_uri):
    client, _, _ = oauth
    response = register(client, redirect_uris=[CALLBACK, redirect_uri])
    assert response.status_code == 400, response.text
    assert response.json()["error"] == "invalid_redirect_uri"


def test_dynamic_registration_issues_distinct_public_client_ids(oauth):
    client, _, _ = oauth
    first = register(client)
    second = register(client, redirect_uris=[CONNECTOR_CALLBACK])
    assert first.status_code == second.status_code == 201
    assert first.json()["redirect_uris"] == [CALLBACK]
    assert second.json()["redirect_uris"] == [CONNECTOR_CALLBACK]
    assert first.json()["token_endpoint_auth_method"] == "none"
    assert first.json()["client_id"] != second.json()["client_id"]
    assert "client_secret" not in first.json()


@pytest.mark.parametrize("auth_method", ["client_secret_basic", "client_secret_post"])
def test_confidential_client_must_use_its_registered_secret(oauth, auth_method):
    client, selected, _ = oauth
    registered = register(client, token_endpoint_auth_method=auth_method)
    assert registered.status_code == 201, registered.text
    client_id = registered.json()["client_id"]
    secret = registered.json()["client_secret"]
    code = authorization_code(client, client_id, selected["api_key"])

    uncredentialed = exchange_code(client, client_id, code)
    assert uncredentialed.status_code == 401
    assert uncredentialed.json()["error"] == "invalid_client"

    if auth_method == "client_secret_basic":
        wrong_secret = exchange_code(client, None, code, auth=(client_id, "wrong-secret"))
        correct_secret = exchange_code(client, None, code, auth=(client_id, secret))
    else:
        wrong_secret = exchange_code(client, client_id, code, client_secret="wrong-secret")
        correct_secret = exchange_code(client, client_id, code, client_secret=secret)
    assert wrong_secret.status_code == 401
    assert wrong_secret.json()["error"] == "invalid_client"
    assert correct_secret.status_code == 200, correct_secret.text
    assert secret not in correct_secret.text


@pytest.mark.parametrize("overrides", [
    {"code_challenge": ""},
    {"code_challenge_method": "plain"},
    {"resource": f"{ORIGIN}/v1/accounts"},
    {"redirect_uri": "https://chatgpt.com/connector/oauth/different-client"},
])
def test_authorize_rejects_invalid_pkce_resource_or_redirect(oauth, overrides):
    client, _, _ = oauth
    response = authorize(client, register_public_client(client), **overrides)
    if response.is_redirect:
        params = redirect_parameters(response)
        assert "error" in params
        assert "code" not in params
    else:
        assert response.status_code == 400, response.text
    assert "set-cookie" not in response.headers


def test_consent_requires_browser_bound_csrf_and_same_origin(oauth):
    client, selected, _ = oauth
    client_id = register_public_client(client)
    page, inputs, _ = start_consent(client, client_id)
    csrf = inputs["csrf_token"]["value"]
    assert inputs["csrf_token"]["type"] == "hidden"
    assert inputs["project_key"]["type"] == "password"
    assert "no-store" in page.headers["cache-control"]
    assert page.headers["referrer-policy"] == "origin"
    cookie = page.headers["set-cookie"].lower()
    assert all(flag in cookie for flag in ("secure", "httponly", "samesite=strict"))

    for wrong_csrf, wrong_origin in (("", ORIGIN), ("tampered", ORIGIN), (csrf, "https://example.test")):
        result = submit_consent(client, wrong_csrf, selected["api_key"], origin=wrong_origin)
        assert result.status_code in {400, 403}, result.text
        assert "location" not in result.headers

    client.cookies.clear()
    result = submit_consent(client, csrf, selected["api_key"])
    assert result.status_code in {400, 403}, result.text
    assert "location" not in result.headers


def test_consent_accepts_only_the_configured_project_key(oauth):
    client, selected, other = oauth
    client_id = register_public_client(client)
    _, inputs, _ = start_consent(client, client_id)
    rejected = submit_consent(client, inputs["csrf_token"]["value"], other["api_key"])
    assert rejected.status_code == 403, rejected.text
    assert "location" not in rejected.headers
    assert other["api_key"] not in rejected.text
    assert authorization_code(client, client_id, selected["api_key"])


def test_denial_preserves_state_and_consumes_consent(oauth):
    client, selected, _ = oauth
    client_id = register_public_client(client)
    _, inputs, state = start_consent(client, client_id)
    csrf = inputs["csrf_token"]["value"]
    cookie = next(iter(client.cookies.jar))
    denied = redirect_parameters(submit_consent(client, csrf, "", decision="deny"), state)
    assert denied["error"] == ["access_denied"]
    assert "code" not in denied

    client.cookies.jar.set_cookie(cookie)
    replay = submit_consent(client, csrf, selected["api_key"])
    assert replay.status_code in {400, 403}, replay.text
    assert "location" not in replay.headers


def test_code_is_bound_to_client_redirect_resource_and_pkce_and_is_single_use(oauth):
    client, selected, _ = oauth
    client_id = register_public_client(client)
    unrelated_id = register_public_client(client)
    code = authorization_code(client, client_id, selected["api_key"])
    for registered_id, overrides in (
        (unrelated_id, {}),
        (client_id, {"redirect_uri": "https://chatgpt.com/connector/oauth/different-client"}),
        (client_id, {"resource": f"{ORIGIN}/v1/accounts"}),
        (client_id, {"code_verifier": "q" * 43}),
    ):
        response = exchange_code(client, registered_id, code, **overrides)
        assert response.status_code == 400, response.text
        assert "access_token" not in response.json()

    tokens = exchange_code(client, client_id, code)
    assert tokens.status_code == 200, tokens.text
    assert tokens.json()["token_type"].lower() == "bearer"
    assert tokens.json()["expires_in"] > 0
    assert tokens.json()["scope"] == "mcp"
    assert "no-store" in tokens.headers["cache-control"]
    replay = exchange_code(client, client_id, code)
    assert replay.status_code == 400, replay.text
    assert replay.json()["error"] == "invalid_grant"


def test_refresh_token_rotates_and_cannot_be_reused(oauth):
    client, selected, _ = oauth
    client_id = register_public_client(client)
    tokens = issue_tokens(client, client_id, selected["api_key"])

    other_client = register_public_client(client)
    for registered_id, overrides in ((other_client, {}), (client_id, {"resource": f"{ORIGIN}/v1/accounts"})):
        denied = refresh(client, registered_id, tokens["refresh_token"], **overrides)
        assert denied.status_code == 400, denied.text
        assert "access_token" not in denied.json()

    rotated = refresh(client, client_id, tokens["refresh_token"])
    assert rotated.status_code == 200, rotated.text
    new_tokens = rotated.json()
    assert new_tokens["access_token"] != tokens["access_token"]
    assert new_tokens["refresh_token"] != tokens["refresh_token"]
    assert refresh(client, client_id, new_tokens["refresh_token"]).status_code == 200

    replay = refresh(client, client_id, tokens["refresh_token"])
    assert replay.status_code == 400, replay.text
    assert replay.json()["error"] == "invalid_grant"


def test_oauth_tool_calls_are_project_scoped_and_rest_requires_project_keys(oauth):
    client, selected, other = oauth
    first_media = upload_media(client, selected["api_key"])
    other_media = upload_media(client, other["api_key"])
    client_id = register_public_client(client)
    tokens = issue_tokens(client, client_id, selected["api_key"])

    initialized = mcp_request(client, tokens["access_token"], "initialize", {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    })
    assert initialized.status_code == 200, initialized.text
    assert initialized.json()["result"]["serverInfo"]["name"] == "Octopus"

    own = get_mcp_media(client, tokens["access_token"], first_media["id"])
    foreign = get_mcp_media(client, tokens["access_token"], other_media["id"])
    assert own.json()["result"]["structuredContent"] == first_media
    assert foreign.json()["result"]["isError"] is True
    assert other_media["id"] not in foreign.text
    assert get_mcp_media(client, other["api_key"], other_media["id"]).json()["result"]["structuredContent"] == other_media

    path = f"/v1/media/{first_media['id']}"
    assert client.get(path, headers=bearer(selected["api_key"])).json() == first_media
    assert client.get(path, headers=bearer(other["api_key"])).status_code == 404
    for unaccepted in (tokens["access_token"], tokens["refresh_token"], "invalid-token"):
        headers = {**bearer(unaccepted), "X-Octopus-Project-Id": selected["id"]}
        assert client.get(path, headers=headers).status_code == 401


def test_project_key_rotation_revokes_access_refresh_and_unexchanged_codes(oauth):
    client, selected, _ = oauth
    client_id = register_public_client(client)
    tokens = issue_tokens(client, client_id, selected["api_key"])
    pending_code = authorization_code(client, client_id, selected["api_key"])

    rotation = client.post(f"/v1/projects/{selected['id']}/rotate-key", headers=bearer(ADMIN_KEY))
    assert rotation.status_code == 200, rotation.text
    assert mcp_request(client, tokens["access_token"], "tools/list", {}).status_code == 401
    assert refresh(client, client_id, tokens["refresh_token"]).json()["error"] == "invalid_grant"
    assert exchange_code(client, client_id, pending_code).json()["error"] == "invalid_grant"
    assert client.get("/v1/accounts", headers=bearer(selected["api_key"])).status_code == 401

    fresh_key = rotation.json()["api_key"]
    assert client.get("/v1/accounts", headers=bearer(fresh_key)).status_code == 200
    new_tokens = issue_tokens(client, client_id, fresh_key)
    assert mcp_request(client, new_tokens["access_token"], "tools/list", {}).status_code == 200


def test_project_key_does_not_appear_in_oauth_responses_logs_or_storage(oauth, octopus_env, caplog):
    client, selected, other = oauth
    client_id = register_public_client(client)
    project_key = selected["api_key"]
    page, inputs, state = start_consent(client, client_id)
    with caplog.at_level("DEBUG"):
        consent = submit_consent(client, inputs["csrf_token"]["value"], project_key)
        code = redirect_parameters(consent, state)["code"][0]
        result = exchange_code(client, client_id, code)
    assert result.status_code == 200, result.text

    for secret in (project_key, other["api_key"], ADMIN_KEY):
        for response in (page, consent, result):
            assert secret not in response.text
            assert all(secret not in header for header in response.headers.values())
        assert secret not in caplog.text

    tokens = result.json()
    credentials = (project_key, other["api_key"], code, tokens["access_token"], tokens["refresh_token"])
    database = Path(octopus_env["OCTOPUS_DATA_DIR"]) / "octopus.sqlite3"
    assert database.is_file()
    for path in database.parent.glob(f"{database.name}*"):
        stored = path.read_bytes()
        for secret in credentials:
            assert secret.encode() not in stored
