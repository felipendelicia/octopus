import httpx
import pytest
from fastapi.testclient import TestClient

from octopus.app import create_app
from octopus.config import Settings
from octopus.providers.base import Account, Credentials
from octopus.store import Store


@pytest.fixture
def stories(tmp_path):
    settings = Settings(
        "admin-test-key-" + "x" * 32, b"s" * 32, tmp_path, "http://localhost:8000", 0.02,
        {
            "FACEBOOK_CLIENT_ID": "fake-facebook-app",
            "FACEBOOK_CLIENT_SECRET": "fake-facebook-secret",
            "INSTAGRAM_CLIENT_ID": "fake-instagram-app",
            "INSTAGRAM_CLIENT_SECRET": "fake-instagram-secret",
            "INSTAGRAM_CONFIG_ID": "123",
            "INSTAGRAM_UNIFIED_BUSINESS_ACCOUNT_IDS": "777",
        },
    )
    store = Store(settings)
    store.initialize()
    project_id = "a" * 32
    project_key = "test-story-project-key"
    accounts = {
        "instagram": ("b" * 32, "777", "professional"),
        "facebook": ("c" * 32, "888", "page"),
        "unverified": ("d" * 32, "999", "professional"),
        "creator": ("e" * 32, "555", "creator"),
        "formerly_verified": ("f" * 32, "444", "business"),
        "direct_business": ("1" * 32, "222", "business"),
    }
    with store.connect(write=True) as conn:
        conn.execute("INSERT INTO projects (id, name, key_hash) VALUES (?, ?, ?)",
                     (project_id, "Stories", settings.digest("project", project_key)))
        for role, (account_id, external_id, kind) in accounts.items():
            platform = "facebook" if role == "facebook" else "instagram"
            unified = role in {"instagram", "unverified", "formerly_verified"}
            credentials = Credentials("fake-token", meta_config_id="123" if unified else None)
            store.save_account(conn, project_id, platform, Account(external_id, role, kind, credentials), account_id)

    with TestClient(create_app(settings), base_url=settings.public_url) as client:
        yield client, {"Authorization": f"Bearer {project_key}"}, {key: value[0] for key, value in accounts.items()}


def test_existing_verified_instagram_and_facebook_can_prepare_stories_over_mcp(stories):
    client, auth, accounts = stories
    media = client.post("/v1/media", headers={**auth, "Content-Type": "image/jpeg"}, content=b"\xff\xd8\xffphoto")
    assert media.status_code == 201, media.text
    media_id = media.json()["id"]
    response = client.post(
        "/mcp", headers={**auth, "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "prepare_publication", "arguments": {
                "targets": [{"account_id": accounts[platform], "format": "story", "media_id": media_id}
                            for platform in ("instagram", "facebook")],
                "idempotency_key": "test-story-two-destinations",
            },
        }},
    )
    result = response.json()["result"]
    assert not result.get("isError"), result
    draft = result["structuredContent"]
    assert draft["status"] == "draft"
    assert [(target["platform"], target["format"], target["status"]) for target in draft["deliveries"]] == [
        ("instagram", "story", "draft"), ("facebook", "story", "draft"),
    ]


def test_accounts_report_story_support_for_their_own_account_type(stories):
    client, auth, accounts = stories
    response = client.get("/v1/accounts", headers=auth)
    assert response.status_code == httpx.codes.OK
    by_id = {account["id"]: account for account in response.json()["accounts"]}
    assert by_id[accounts["instagram"]]["kind"] == "business"
    assert by_id[accounts["instagram"]]["formats"]["story"] == {
        "text_only": False, "media_types": ["image/jpeg", "video/mp4"],
    }
    assert by_id[accounts["facebook"]]["formats"]["story"] == {
        "text_only": False, "media_types": ["image/jpeg", "image/png", "video/mp4"],
    }
    for role in ("unverified", "creator", "formerly_verified"):
        assert "story" not in by_id[accounts[role]]["formats"]
        assert "post" in by_id[accounts[role]]["formats"]
    assert "story" in by_id[accounts["direct_business"]]["formats"]
    assert all("credentials" not in account for account in by_id.values())
