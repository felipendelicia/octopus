import json
import unittest
from email import policy
from email.parser import BytesParser
from itertools import product
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx

from octopus.providers.meta import FacebookProvider, InstagramProvider
from octopus.providers.base import Account, Content, Credentials, Media, ProviderError


CONFIG = {
    "FACEBOOK_CLIENT_ID": "facebook-client",
    "FACEBOOK_CLIENT_SECRET": "facebook-secret",
    "INSTAGRAM_CLIENT_ID": "instagram-client",
    "INSTAGRAM_CLIENT_SECRET": "instagram-secret",
}
UNIFIED_CONFIG = {**CONFIG, "INSTAGRAM_CONFIG_ID": "123"}
REDIRECT_URI = "https://octopus.test/oauth/callback"
PAGE = Account("56", "Example Page", "page", Credentials("page-token"))
INSTAGRAM = Account("78", "example", "business", Credentials("ig-token"))
IMAGE = Media(Path("photo.jpg"), "image/jpeg", "https://cdn.test/photo.jpg")
VIDEO = Media(Path("video.mp4"), "video/mp4", "https://cdn.test/video.mp4")


class MetaOAuthTests(unittest.IsolatedAsyncioTestCase):
    async def test_unified_login_discovers_only_the_shared_instagram_accounts(self):
        provider = InstagramProvider({**UNIFIED_CONFIG, "INSTAGRAM_UNIFIED_BUSINESS_ACCOUNT_IDS": "79, 80"})
        self.assertTrue(provider.configured)
        callback = "https://octopus.test/oauth/instagram/callback"
        url = urlsplit(provider.authorization_url(callback, "state +/", "unused"))
        self.assertEqual((url.scheme, url.netloc, url.path), ("https", "www.facebook.com", "/dialog/oauth"))
        self.assertEqual(parse_qs(url.query), {
            "client_id": ["instagram-client"], "config_id": ["123"], "redirect_uri": [callback],
            "response_type": ["code"], "prompt": ["login"], "state": ["state +/"],
            "display": ["popup"], "override_default_response_type": ["true"],
        })
        calls = []

        def graph(request):
            self.assertEqual((request.method, request.url.host), ("GET", "graph.facebook.com"))
            path = request.url.path
            calls.append(path)
            params = dict(request.url.params)
            if path == "/v27.0/oauth/access_token":
                self.assertEqual(params, {
                    "client_id": "instagram-client", "client_secret": "instagram-secret",
                    "redirect_uri": callback, "code": "unified-code",
                })
                return httpx.Response(200, json={"access_token": "system-token", "token_type": "bearer"})
            self.assertEqual(request.headers["Authorization"], "Bearer system-token")
            if path == "/v27.0/me":
                self.assertEqual(params, {"fields": "client_business_id"})
                return httpx.Response(200, json={"client_business_id": "22", "id": "not-the-ig-id"})
            self.assertEqual(path, "/v27.0/me/assigned_instagram_accounts")
            self.assertEqual(params["fields"], "id,username")
            if "after" not in params:
                return httpx.Response(200, json={
                    "data": [{"id": "78", "username": "example"}, {"id": "missing-username"}],
                    "paging": {"cursors": {"after": "page-two"}, "next": "https://unexpected.test/next?access_token=secret"},
                })
            self.assertEqual(params["after"], "page-two")
            return httpx.Response(200, json={"data": [
                {"id": "78", "username": "example"}, {"id": 79, "username": "another"},
            ]})

        async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
            accounts = await provider.exchange(client, "unified-code", callback, "unused")

        self.assertEqual(calls, [
            "/v27.0/oauth/access_token", "/v27.0/me", "/v27.0/me/assigned_instagram_accounts",
            "/v27.0/me/assigned_instagram_accounts",
        ])
        credentials = Credentials(
            "system-token", meta_config_id="123", meta_business_id="22", refresh_before_seconds=0,
        )
        self.assertEqual(accounts, [
            Account("78", "example", "professional", credentials),
            Account("79", "another", "business", credentials),
        ])
        with self.assertRaises(ProviderError):
            provider.validate(accounts[0].kind, "story", "", IMAGE.content_type)
        provider.validate(accounts[1].kind, "story", "", IMAGE.content_type)

    async def test_unified_login_reconnect_never_calls_the_direct_refresh_endpoint(self):
        def unexpected_request(request):
            self.fail(f"Unexpected request to {request.url.host}")

        credentials = Credentials("system-token", meta_config_id="123", meta_business_id="22")
        async with httpx.AsyncClient(transport=httpx.MockTransport(unexpected_request)) as client:
            with self.assertRaises(ProviderError) as caught:
                await InstagramProvider(UNIFIED_CONFIG).refresh(client, credentials)
        self.assertTrue(caught.exception.reconnect)

    def test_unified_login_requires_a_numeric_configuration_id_and_app_credentials(self):
        self.assertFalse(InstagramProvider({**UNIFIED_CONFIG, "INSTAGRAM_CONFIG_ID": "not-an-id"}).configured)
        self.assertFalse(InstagramProvider({"INSTAGRAM_CONFIG_ID": "123"}).configured)

    async def test_facebook_exchanges_for_long_lived_page_token_and_filters_tasks(self):
        provider = FacebookProvider(CONFIG)
        authorization = parse_qs(urlsplit(provider.authorization_url(REDIRECT_URI, "state", "unused")).query)
        self.assertEqual(authorization["state"], ["state"])
        self.assertEqual(set(authorization["scope"][0].split(",")), {
            "pages_show_list", "pages_read_engagement", "pages_manage_posts",
        })

        def graph(request):
            params = dict(request.url.params)
            if request.url.path == "/v27.0/oauth/access_token" and "code" in params:
                self.assertEqual(params["code"], "facebook-code")
                self.assertEqual(params["redirect_uri"], REDIRECT_URI)
                return httpx.Response(200, json={"access_token": "short-lived"})
            if request.url.path == "/v27.0/oauth/access_token":
                self.assertEqual(params["grant_type"], "fb_exchange_token")
                self.assertEqual(params["fb_exchange_token"], "short-lived")
                return httpx.Response(200, json={"access_token": "long-lived", "expires_in": 5183944})
            if request.url.path == "/v27.0/me/permissions":
                return httpx.Response(200, json={"data": [
                    {"permission": "pages_show_list", "status": "granted"},
                    {"permission": "pages_read_engagement", "status": "granted"},
                    {"permission": "pages_manage_posts", "status": "granted"},
                ]})
            self.assertEqual(request.url.path, "/v27.0/me/accounts")
            self.assertEqual(request.headers["Authorization"], "Bearer long-lived")
            if "after" not in params:
                return httpx.Response(200, json={
                    "data": [{"id": "37", "name": "View Only", "access_token": "view", "tasks": ["ANALYZE"]}],
                    "paging": {"cursors": {"after": "page-two"}, "next": "https://graph.facebook.com/next"},
                })
            self.assertEqual(params["after"], "page-two")
            return httpx.Response(200, json={"data": [{
                "id": "56", "name": "Example Page", "access_token": "page-token", "tasks": ["CREATE_CONTENT"],
            }]})

        async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
            accounts = await provider.exchange(client, "facebook-code", REDIRECT_URI, "unused")
            self.assertEqual(accounts, [PAGE])
            with self.assertRaises(ProviderError) as caught:
                await provider.refresh(client, PAGE.credentials)
        self.assertTrue(caught.exception.reconnect)

    async def test_facebook_connection_rejects_declined_publish_permission(self):
        def graph(request):
            if request.url.path == "/v27.0/oauth/access_token":
                return httpx.Response(200, json={"access_token": "user-token"})
            self.assertEqual(request.url.path, "/v27.0/me/permissions")
            return httpx.Response(200, json={"data": [
                {"permission": "pages_show_list", "status": "granted"},
                {"permission": "pages_read_engagement", "status": "granted"},
                {"permission": "pages_manage_posts", "status": "declined"},
            ]})

        async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
            with self.assertRaises(ProviderError) as caught:
                await FacebookProvider(CONFIG).exchange(client, "facebook-code", REDIRECT_URI, "unused")
        self.assertEqual(caught.exception.code, "permission_missing")

    async def test_instagram_discovers_creator_and_rotates_long_lived_token(self):
        provider = InstagramProvider(CONFIG)
        authorization = parse_qs(urlsplit(provider.authorization_url(REDIRECT_URI, "state", "unused")).query)
        self.assertEqual(authorization["state"], ["state"])
        self.assertEqual(set(authorization["scope"][0].split(",")), {
            "instagram_business_basic", "instagram_business_content_publish",
        })

        def graph(request):
            if request.url.host == "api.instagram.com":
                self.assertEqual(request.method, "POST")
                fields = parse_qs(request.content.decode())
                self.assertEqual(fields["code"], ["ig-code"])
                self.assertEqual(fields["client_id"], ["instagram-client"])
                self.assertEqual(fields["redirect_uri"], [REDIRECT_URI])
                return httpx.Response(200, json={"data": [{
                    "access_token": "ig-short", "user_id": "11",
                    "permissions": "instagram_business_basic,instagram_business_content_publish",
                }]})
            if request.url.path == "/access_token":
                self.assertEqual(request.url.params["grant_type"], "ig_exchange_token")
                self.assertEqual(request.url.params["access_token"], "ig-short")
                return httpx.Response(200, json={"access_token": "ig-long", "expires_in": 5183944})
            if request.url.path == "/v27.0/me":
                self.assertIn("account_type", request.url.params["fields"])
                self.assertEqual(request.headers["Authorization"], "Bearer ig-long")
                return httpx.Response(200, json={"user_id": "78", "username": "example", "account_type": "Media_Creator"})
            self.assertEqual(request.url.path, "/refresh_access_token")
            self.assertEqual(request.url.params["access_token"], "ig-long")
            self.assertEqual(request.url.params["grant_type"], "ig_refresh_token")
            return httpx.Response(200, json={"access_token": "ig-rotated", "expires_in": 5183944})

        async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
            [account] = await provider.exchange(client, "ig-code", REDIRECT_URI, "unused")
            rotated = await provider.refresh(client, account.credentials)
        self.assertEqual((account.external_id, account.name, account.kind), ("78", "example", "creator"))
        self.assertEqual(rotated.access_token, "ig-rotated")
        self.assertIsNotNone(rotated.expires_at)
        with self.assertRaises(ProviderError):
            provider.validate(account.kind, "story", "", IMAGE.content_type)


class MetaPublishTests(unittest.IsolatedAsyncioTestCase):
    async def test_facebook_publishes_each_feed_format_with_the_correct_endpoint(self):
        cases = (
            (None, "graph.facebook.com", "feed", {"message": "caption"}, {"id": "56_12"}, "56_12"),
            (IMAGE, "graph.facebook.com", "photos", {"url": IMAGE.url, "caption": "caption"}, {"id": "14", "post_id": "56_14"}, "56_14"),
            (VIDEO, "graph-video.facebook.com", "videos", {"file_url": VIDEO.url, "description": "caption"}, {"id": "16"}, "16"),
        )
        for media, host, endpoint, expected, payload, external_id in cases:
            with self.subTest(endpoint=endpoint):
                def graph(request):
                    self.assertEqual(request.headers["Authorization"], "Bearer page-token")
                    if request.method == "GET":
                        self.assertEqual(request.url.path, f"/v27.0/{external_id}")
                        return httpx.Response(200, json={"permalink_url": "https://www.facebook.com/example"})
                    self.assertEqual(request.url.host, host)
                    self.assertEqual(request.url.path, f"/v27.0/56/{endpoint}")
                    if endpoint == "videos":
                        content_type = request.headers["Content-Type"]
                        self.assertTrue(content_type.startswith("multipart/form-data; boundary="))
                        message = BytesParser(policy=policy.default).parsebytes(
                            f"Content-Type: {content_type}\r\n\r\n".encode() + request.content,
                        )
                        fields = {part.get_param("name", header="Content-Disposition"): part.get_content() for part in message.iter_parts()}
                        self.assertEqual(fields, expected)
                    else:
                        self.assertEqual(json.loads(request.content), expected)
                    return httpx.Response(200, json=payload)

                async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
                    result = await FacebookProvider(CONFIG).publish(client, PAGE, Content("post", "caption", media))
                self.assertEqual(result.external_id, external_id)

    async def test_facebook_photo_story_only_publishes_the_unpublished_upload_as_a_story(self):
        calls = []

        def graph(request):
            calls.append((request.method, request.url.path))
            if request.url.path == "/v27.0/56/photos":
                self.assertEqual(json.loads(request.content), {"url": IMAGE.url, "published": False})
                return httpx.Response(200, json={"id": "14"})
            if request.url.path == "/v27.0/56/photo_stories":
                self.assertEqual(json.loads(request.content), {"photo_id": "14"})
                return httpx.Response(200, json={"success": True, "post_id": "12"})
            self.assertEqual(request.url.path, "/v27.0/56/stories")
            return httpx.Response(200, json={"data": [{
                "post_id": "12", "status": "PUBLISHED", "media_type": "photo", "media_id": "14",
                "url": "https://www.facebook.com/stories/56/12",
            }]})

        async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
            result = await FacebookProvider(CONFIG).publish(client, PAGE, Content("story", "", IMAGE))
        self.assertEqual(calls, [("POST", "/v27.0/56/photos"), ("POST", "/v27.0/56/photo_stories"), ("GET", "/v27.0/56/stories")])
        self.assertEqual(result.url, "https://www.facebook.com/stories/56/12")

    async def test_facebook_video_story_starts_uploads_and_finishes_once(self):
        phases = []

        def graph(request):
            if request.method == "GET":
                return httpx.Response(200, json={"data": []})
            if request.url.host == "rupload.facebook.com":
                phases.append("upload")
                self.assertEqual(request.headers["file_url"], VIDEO.url)
                self.assertEqual(request.headers["Authorization"], "OAuth page-token")
                return httpx.Response(200, json={"success": True})
            self.assertEqual(request.url.path, "/v27.0/56/video_stories")
            data = json.loads(request.content)
            phases.append(data["upload_phase"])
            if data["upload_phase"] == "start":
                return httpx.Response(200, json={"video_id": "15", "upload_url": "https://rupload.facebook.com/video-upload/v27.0/15"})
            self.assertEqual(data, {"upload_phase": "finish", "video_id": "15"})
            return httpx.Response(200, json={"success": True, "post_id": 16})

        async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
            result = await FacebookProvider(CONFIG).publish(client, PAGE, Content("story", "", VIDEO))
        self.assertEqual(phases, ["start", "upload", "finish"])
        self.assertEqual(result.external_id, "16")

    async def test_facebook_story_requires_explicit_success_and_a_post_id(self):
        cases = (
            ({"success": False, "post_id": "story"}, "story_publish_failed", False),
            ({"post_id": "story"}, "invalid_provider_response", True),
            ({"success": "true", "post_id": "story"}, "invalid_provider_response", True),
            ({"success": True}, "invalid_provider_response", True),
        )
        for response, error_code, unknown in cases:
            with self.subTest(response=response):
                requests = []

                def graph(request):
                    requests.append((request.method, request.url.path))
                    if request.url.path.endswith("/photos"):
                        return httpx.Response(200, json={"id": "photo"})
                    if request.url.path.endswith("/photo_stories"):
                        return httpx.Response(200, json=response)
                    return httpx.Response(200, json={"data": []})

                async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
                    with self.assertRaises(ProviderError) as caught:
                        await FacebookProvider(CONFIG).publish(client, PAGE, Content("story", "", IMAGE))
                self.assertEqual(caught.exception.code, error_code)
                self.assertEqual(caught.exception.unknown, unknown)
                self.assertIsNone(caught.exception.retry_after)
                self.assertEqual(requests, [("POST", "/v27.0/56/photos"), ("POST", "/v27.0/56/photo_stories")])

    async def test_instagram_creates_and_publishes_the_correct_container_for_each_format(self):
        cases = (
            (Content("post", "caption", IMAGE), {"image_url": IMAGE.url, "caption": "caption"}),
            (Content("reel", "caption", VIDEO), {"video_url": VIDEO.url, "media_type": "REELS", "caption": "caption"}),
            (Content("story", "", IMAGE), {"image_url": IMAGE.url, "media_type": "STORIES"}),
            (Content("story", "", VIDEO), {"video_url": VIDEO.url, "media_type": "STORIES"}),
        )
        unified = Account("78", "example", "business", Credentials("ig-token", meta_config_id="123"))
        modes = ((INSTAGRAM, "graph.instagram.com"), (unified, "graph.facebook.com"))
        for (content, expected), (account, host) in product(cases, modes):
            with self.subTest(format=content.format, media=content.media, host=host):
                seen = []

                def graph(request):
                    self.assertEqual(request.url.host, host)
                    self.assertEqual(request.headers["Authorization"], "Bearer ig-token")
                    seen.append(request.url.path)
                    if request.url.path == "/v27.0/78/media":
                        self.assertEqual(json.loads(request.content), expected)
                        return httpx.Response(200, json={"id": "container"})
                    if request.url.path == "/v27.0/container":
                        return httpx.Response(200, json={"status_code": "FINISHED"})
                    if request.url.path == "/v27.0/78/media_publish":
                        self.assertEqual(json.loads(request.content), {"creation_id": "container"})
                        return httpx.Response(200, json={"id": "published"})
                    self.assertEqual(request.url.path, "/v27.0/published")
                    return httpx.Response(500, json={"error": {"message": "link not visible yet"}})

                async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
                    result = await InstagramProvider(UNIFIED_CONFIG).publish(client, account, content)
                self.assertEqual(result.external_id, "published")
                self.assertEqual(seen[:3], ["/v27.0/78/media", "/v27.0/container", "/v27.0/78/media_publish"])

    async def test_instagram_distinguishes_upload_timeout_and_ambiguous_publish_timeout(self):
        for timing, unknown in (("create", False), ("publish", True)):
            with self.subTest(timing=timing):
                def graph(request):
                    if timing == "create" or request.url.path.endswith("/media_publish"):
                        raise httpx.ReadTimeout("body not received", request=request)
                    if request.method == "GET":
                        return httpx.Response(200, json={"status_code": "FINISHED"})
                    return httpx.Response(200, json={"id": "container"})

                async with httpx.AsyncClient(transport=httpx.MockTransport(graph)) as client:
                    with self.assertRaises(ProviderError) as caught:
                        await InstagramProvider(CONFIG).publish(client, INSTAGRAM, Content("reel", "", VIDEO))
                self.assertEqual(caught.exception.unknown, unknown)
