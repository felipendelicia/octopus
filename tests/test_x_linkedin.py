import asyncio
import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from octopus.providers.base import Account, Content, Credentials, Media, ProviderError
from octopus.providers.linkedin import LinkedInProvider
from octopus.providers.x import XProvider


def run(request_handler, operation):
    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(request_handler)) as client:
            return await operation(client)

    return asyncio.run(exercise())


def x_provider():
    return XProvider({"X_CLIENT_ID": "client", "X_CLIENT_SECRET": "secret"})


def linkedin_provider():
    return LinkedInProvider({"LINKEDIN_CLIENT_ID": "client", "LINKEDIN_CLIENT_SECRET": "secret"})


def test_x_pkce_connect_and_refresh_identifies_the_authorizing_account():
    provider = x_provider()
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    redirect = "https://example.org/callback"
    url = urlsplit(provider.authorization_url(redirect, "state-value", verifier))
    assert url.netloc == "x.com"
    query = parse_qs(url.query)
    assert query["state"] == ["state-value"]
    assert query["code_challenge"] == ["E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"]
    assert set(query["scope"][0].split()) == {
        "tweet.read", "tweet.write", "users.read", "media.write", "offline.access",
    }

    def handler(request):
        if request.url.path == "/2/oauth2/token":
            assert request.headers["Authorization"] == "Basic Y2xpZW50OnNlY3JldA=="
            data = parse_qs(request.content.decode())
            if data["grant_type"] == ["authorization_code"]:
                assert data["code_verifier"] == [verifier]
                assert data["redirect_uri"] == [redirect]
                return httpx.Response(200, json={
                    "access_token": "initial", "refresh_token": "first", "expires_in": 7200,
                })
            assert data["refresh_token"] == ["first"]
            return httpx.Response(200, json={
                "access_token": "renewed", "refresh_token": "second", "expires_in": 7200,
            })
        assert request.url.path == "/2/users/me"
        assert request.headers["Authorization"] == "Bearer initial"
        return httpx.Response(200, json={"data": {"id": "123", "name": "Brand", "username": "brand"}})

    account, = run(handler, lambda client: provider.exchange(client, "code", redirect, verifier))
    assert (account.external_id, account.name, account.kind) == ("123", "@brand", "account")
    refreshed = run(handler, lambda client: provider.refresh(client, account.credentials))
    assert (refreshed.access_token, refreshed.refresh_token) == ("renewed", "second")


def test_x_image_upload_is_attached_to_the_brand_post(tmp_path):
    image = tmp_path / "brand.png"
    image.write_bytes(b"image bytes")
    provider = x_provider()
    account = Account("123", "@brand", "account", Credentials("user-token"))

    def handler(request):
        assert request.headers["Authorization"] == "Bearer user-token"
        if request.url.path == "/2/media/upload":
            assert b"image bytes" in request.content
            assert b"tweet_image" in request.content
            return httpx.Response(200, json={"data": {"id": "888"}})
        assert request.url.path == "/2/tweets"
        assert json.loads(request.content) == {"text": "Hello", "media": {"media_ids": ["888"]}}
        return httpx.Response(201, json={"data": {"id": "999", "text": "Hello"}})

    content = Content("post", "Hello", Media(image, "image/png", ""))
    result = run(handler, lambda client: provider.publish(client, account, content))
    assert result.external_id == "999"
    assert result.url == "https://x.com/i/web/status/999"


def test_x_video_waits_for_processing_before_creating_post(tmp_path):
    video = tmp_path / "video.mp4"
    video.write_bytes(b"video")
    provider = x_provider()
    account = Account("123", "@brand", "account", Credentials("user-token"))
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path.endswith("/initialize"):
            assert json.loads(request.content) == {
                "total_bytes": 5, "media_type": "video/mp4", "media_category": "tweet_video",
            }
            return httpx.Response(200, json={"data": {"id": "888"}})
        if request.url.path.endswith("/append"):
            assert b"segment_index" in request.content
            assert b"video" in request.content
            return httpx.Response(204)
        if request.url.path.endswith("/finalize"):
            return httpx.Response(200, json={"data": {"processing_info": {
                "state": "pending", "check_after_secs": 0,
            }}})
        if request.method == "GET":
            assert request.url.params["command"] == "STATUS"
            assert request.url.params["media_id"] == "888"
            return httpx.Response(200, json={"data": {"processing_info": {"state": "succeeded"}}})
        assert json.loads(request.content) == {"media": {"media_ids": ["888"]}}
        return httpx.Response(201, json={"data": {"id": "999"}})

    content = Content("post", "", Media(video, "video/mp4", ""))
    run(handler, lambda client: provider.publish(client, account, content))
    assert calls == [
        ("POST", "/2/media/upload/initialize"), ("POST", "/2/media/upload/888/append"),
        ("POST", "/2/media/upload/888/finalize"), ("GET", "/2/media/upload"),
        ("POST", "/2/tweets"),
    ]


def test_linkedin_discovers_only_approved_pages_and_uses_the_org_as_author():
    provider = linkedin_provider()
    redirect = "https://example.org/callback"
    url = urlsplit(provider.authorization_url(redirect, "state-value", "verifier"))
    assert set(parse_qs(url.query)["scope"][0].split()) == {
        "rw_organization_admin", "w_organization_social",
    }

    def handler(request):
        if request.url.path == "/oauth/v2/accessToken":
            assert parse_qs(request.content.decode())["redirect_uri"] == [redirect]
            return httpx.Response(200, json={"access_token": "member-token", "expires_in": 3600})
        assert request.headers["Authorization"] == "Bearer member-token"
        assert request.headers["Linkedin-Version"] == "202611"
        assert request.headers["X-Restli-Protocol-Version"] == "2.0.0"
        if request.url.path == "/rest/organizationAcls":
            if request.url.params["start"] == "0":
                return httpx.Response(200, json={
                    "elements": [
                        {"organization": "urn:li:organization:123", "role": "ADMINISTRATOR", "state": "APPROVED"},
                        {"organization": "urn:li:organization:456", "role": "ADMINISTRATOR", "state": "REVOKED"},
                    ],
                    "paging": {"links": [{"rel": "next", "href": "/rest/organizationAcls?start=100"}]},
                })
            assert request.url.params["start"] == "100"
            return httpx.Response(200, json={"elements": [
                {"organizationTarget": "urn:li:organization:789", "role": "ADMINISTRATOR", "state": "APPROVED"},
            ]})
        if request.url.path == "/rest/organizations/123":
            return httpx.Response(200, json={"localizedName": "Alpha brand"})
        if request.url.path == "/rest/organizations/789":
            return httpx.Response(200, json={"localizedName": "Beta brand"})
        assert request.url.path == "/rest/posts"
        body = json.loads(request.content)
        assert body["author"] == "urn:li:organization:789"
        assert body["commentary"] == "News"
        assert body["lifecycleState"] == "PUBLISHED"
        return httpx.Response(201, headers={"x-restli-id": "urn:li:share:35"})

    accounts = run(handler, lambda client: provider.exchange(client, "code", redirect, ""))
    assert [(account.external_id, account.name, account.kind) for account in accounts] == [
        ("urn:li:organization:123", "Alpha brand", "page"),
        ("urn:li:organization:789", "Beta brand", "page"),
    ]
    result = run(handler, lambda client: provider.publish(client, accounts[1], Content("post", "News", None)))
    assert result.external_id == "urn:li:share:35"
    assert result.url == "https://www.linkedin.com/feed/update/urn:li:share:35/"


def test_linkedin_uploads_an_image_for_its_page_before_publishing(tmp_path):
    image = tmp_path / "brand.png"
    image.write_bytes(b"image bytes")
    provider = linkedin_provider()
    account = Account("urn:li:organization:123", "Brand", "page", Credentials("member-token"))
    calls = []

    def handler(request):
        calls.append(request.url.path)
        if request.url.path == "/rest/images":
            assert request.url.params["action"] == "initializeUpload"
            assert json.loads(request.content)["initializeUploadRequest"]["owner"] == account.external_id
            return httpx.Response(200, json={"value": {
                "image": "urn:li:image:456", "uploadUrl": "https://www.linkedin.com/dms-uploads/image",
            }})
        if request.url.path == "/dms-uploads/image":
            assert request.method == "PUT"
            assert request.content == b"image bytes"
            return httpx.Response(201)
        if request.url.path == "/rest/images/urn:li:image:456":
            return httpx.Response(200, json={"status": "AVAILABLE"})
        assert request.url.path == "/rest/posts"
        assert json.loads(request.content)["content"] == {"media": {"id": "urn:li:image:456"}}
        return httpx.Response(201, headers={"x-restli-id": "urn:li:share:35"})

    content = Content("post", "News", Media(image, "image/png", ""))
    run(handler, lambda client: provider.publish(client, account, content))
    assert calls == ["/rest/images", "/dms-uploads/image", "/rest/images/urn:li:image:456", "/rest/posts"]


def test_linkedin_video_upload_uses_inclusive_ranges_and_finalizes_with_etags(tmp_path):
    path = tmp_path / "video.mp4"
    path.write_bytes(b"video")
    provider = linkedin_provider()
    account = Account("urn:li:organization:123", "Brand", "page", Credentials("member-token"))

    def handler(request):
        if request.url.path == "/rest/videos" and request.url.params["action"] == "initializeUpload":
            assert json.loads(request.content)["initializeUploadRequest"]["fileSizeBytes"] == 5
            return httpx.Response(200, json={"value": {
                "video": "urn:li:video:456", "uploadToken": "upload-token", "uploadInstructions": [
                    {"firstByte": 0, "lastByte": 2, "uploadUrl": "https://www.linkedin.com/dms-uploads/1"},
                    {"firstByte": 3, "lastByte": 4194303, "uploadUrl": "https://www.linkedin.com/dms-uploads/2"},
                ],
            }})
        if request.url.path == "/dms-uploads/1":
            assert request.content == b"vid"
            assert "Authorization" not in request.headers
            return httpx.Response(201, headers={"etag": '"first"'})
        if request.url.path == "/dms-uploads/2":
            assert request.content == b"eo"
            return httpx.Response(201, headers={"etag": '"second"'})
        if request.url.path == "/rest/videos":
            assert request.url.params["action"] == "finalizeUpload"
            assert json.loads(request.content)["finalizeUploadRequest"] == {
                "video": "urn:li:video:456", "uploadToken": "upload-token", "uploadedPartIds": ["first", "second"],
            }
            return httpx.Response(200)
        if request.url.path == "/rest/videos/urn:li:video:456":
            return httpx.Response(200, json={"status": "AVAILABLE"})
        assert request.url.path == "/rest/posts"
        assert json.loads(request.content)["content"] == {"media": {"id": "urn:li:video:456"}}
        return httpx.Response(201, headers={"x-restli-id": "urn:li:ugcPost:35"})

    content = Content("post", "News", Media(path, "video/mp4", ""))
    result = run(handler, lambda client: provider.publish(client, account, content))
    assert result.external_id == "urn:li:ugcPost:35"


@pytest.mark.parametrize("provider, kind", [(x_provider(), "account"), (linkedin_provider(), "page")])
def test_x_and_linkedin_validate_unsupported_formats_and_empty_posts(provider, kind):
    for format, text, mime in [
        ("story", "News", "image/png"), ("reel", "News", "video/mp4"), ("post", " ", None),
    ]:
        with pytest.raises(ProviderError):
            provider.validate(kind, format, text, mime)

    provider.validate(kind, "post", "", "image/png")


def test_x_server_error_during_final_write_marks_publication_as_unknown():
    provider = x_provider()
    account = Account("123", "@brand", "account", Credentials("user-token"))

    def handler(request):
        assert request.url.path == "/2/tweets"
        return httpx.Response(503, json={"detail": "private server message user-token"})

    with pytest.raises(ProviderError) as exc:
        run(handler, lambda client: provider.publish(client, account, Content("post", "Hello", None)))
    assert exc.value.unknown
    assert "user-token" not in str(exc.value)


def test_linkedin_preserves_literal_punctuation_and_native_hashtags_in_commentary():
    provider = linkedin_provider()
    account = Account("urn:li:organization:123", "Brand", "page", Credentials("member-token"))

    def handler(request):
        assert request.url.path == "/rest/posts"
        assert json.loads(request.content)["commentary"] == r"Launch \(beta\) \* DM \@Support #Octopus"
        return httpx.Response(201, headers={"x-restli-id": "urn:li:share:35"})

    content = Content("post", "Launch (beta) * DM @Support #Octopus", None)
    run(handler, lambda client: provider.publish(client, account, content))


def test_linkedin_will_not_send_an_image_or_bearer_to_an_untrusted_upload_origin(tmp_path):
    image = tmp_path / "brand.png"
    image.write_bytes(b"image bytes")
    provider = linkedin_provider()
    account = Account("urn:li:organization:123", "Brand", "page", Credentials("member-token"))

    def handler(request):
        assert request.url.host == "api.linkedin.com"
        assert request.url.path == "/rest/images"
        return httpx.Response(200, json={"value": {
            "image": "urn:li:image:456", "uploadUrl": "https://www.linkedin.com.example.org/dms-uploads/image",
        }})

    content = Content("post", "News", Media(image, "image/png", ""))
    with pytest.raises(ProviderError) as exc:
        run(handler, lambda client: provider.publish(client, account, content))
    assert not exc.value.unknown


def test_x_treats_a_malformed_success_response_as_unknown():
    provider = x_provider()
    account = Account("123", "@brand", "account", Credentials("user-token"))

    def handler(request):
        assert request.url.path == "/2/tweets"
        return httpx.Response(201, json={"data": [{"id": "123"}]})

    with pytest.raises(ProviderError) as exc:
        run(handler, lambda client: provider.publish(client, account, Content("post", "Hello", None)))
    assert exc.value.unknown
