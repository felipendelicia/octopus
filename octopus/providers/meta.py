import asyncio
import time
from collections.abc import Mapping
from urllib.parse import urlencode

import httpx

from octopus.config import instagram_business_account_ids

from .base import Account, Content, Credentials, Media, ProviderError, Result, json_request


FACEBOOK = "https://graph.facebook.com"
FACEBOOK_VIDEO = "https://graph-video.facebook.com"
INSTAGRAM = "https://graph.instagram.com"
JPEG = "image/jpeg"
PNG = "image/png"
MP4 = "video/mp4"
FACEBOOK_SCOPES = ("pages_show_list", "pages_read_engagement", "pages_manage_posts")
INSTAGRAM_SCOPES = ("instagram_business_basic", "instagram_business_content_publish")
PAGE_PUBLISH_TASKS = ("CREATE_CONTENT", "PROFILE_PLUS_CREATE_CONTENT", "PROFILE_PLUS_FULL_CONTROL")


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _value(data: dict, key: str) -> str | None:
    value = data.get(key)
    if isinstance(value, str) and value:
        return value
    if type(value) is int:
        return str(value)
    return None


def _required(data: dict, key: str, *, publishing: bool = False) -> str:
    value = _value(data, key)
    if value is None:
        raise ProviderError(
            "invalid_provider_response", f"Meta no devolvió el campo {key}.", unknown=publishing,
        )
    return value


def _rows(data: dict) -> list[dict]:
    rows = data.get("data")
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict)]


def _next_cursor(data: dict) -> str | None:
    paging = data.get("paging")
    cursors = paging.get("cursors") if isinstance(paging, dict) and paging.get("next") else None
    return _value(cursors, "after") if isinstance(cursors, dict) else None


def _instagram_record(data: dict) -> dict:
    # Meta documents a data envelope. Older versions can return the record directly.
    return next(iter(_rows(data)), data)


def _instagram_expiration(data: dict, *, can_be_permanent: bool = False) -> float | None:
    if can_be_permanent and "expires_in" not in data:
        return None
    try:
        expires_in = int(_required(data, "expires_in"))
        if expires_in > 0:
            return time.time() + expires_in
        if expires_in == 0 and can_be_permanent:
            return None
    except (ValueError, OverflowError):
        pass
    raise ProviderError("invalid_provider_response", "Instagram devolvió un vencimiento inválido.")


def _instagram_credentials(data: dict) -> Credentials:
    return Credentials(_required(data, "access_token"), expires_at=_instagram_expiration(data))


def _kind_error() -> ProviderError:
    return ProviderError("unsupported_account", "Este tipo de cuenta no admite el formato solicitado.")


async def _permalink(client: httpx.AsyncClient, url: str, token: str, field: str) -> str | None:
    try:
        data = await json_request(client, "GET", url, headers=_bearer(token), params={"fields": field})
    except ProviderError:
        return None
    return _value(data, field)


class FacebookProvider:
    platform = "facebook"
    formats = {"post": (None, JPEG, PNG, MP4), "story": (JPEG, PNG, MP4)}

    def __init__(self, config: Mapping[str, str]):
        self.client_id = config.get("FACEBOOK_CLIENT_ID", "")
        self.client_secret = config.get("FACEBOOK_CLIENT_SECRET", "")
        self.config_id = config.get("FACEBOOK_CONFIG_ID", "")
        self.version = config.get("META_API_VERSION") or "v27.0"
        self.graph = f"{FACEBOOK}/{self.version}"

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self.client_secret)

    def authorization_url(self, redirect_uri: str, state: str, verifier: str) -> str:
        params = {"client_id": self.client_id, "redirect_uri": redirect_uri, "state": state, "response_type": "code"}
        if self.config_id:
            params["config_id"] = self.config_id
            params["override_default_response_type"] = "true"
        else:
            params["scope"] = ",".join(FACEBOOK_SCOPES)
            params["auth_type"] = "rerequest"
        return f"https://www.facebook.com/{self.version}/dialog/oauth?{urlencode(params)}"

    async def exchange(
        self, client: httpx.AsyncClient, code: str, redirect_uri: str, verifier: str,
    ) -> list[Account]:
        token_url = f"{self.graph}/oauth/access_token"
        app = {"client_id": self.client_id, "client_secret": self.client_secret}
        short_lived = await json_request(
            client, "GET", token_url, params={**app, "code": code, "redirect_uri": redirect_uri},
        )
        data = await json_request(client, "GET", token_url, params={
            **app, "grant_type": "fb_exchange_token", "fb_exchange_token": _required(short_lived, "access_token"),
        })
        user_token = _required(data, "access_token")
        permissions = await json_request(
            client, "GET", f"{self.graph}/me/permissions", headers=_bearer(user_token), params={"limit": "100"},
        )
        granted = {_value(row, "permission") for row in _rows(permissions) if row.get("status") == "granted"}
        if not granted.issuperset(FACEBOOK_SCOPES):
            raise ProviderError("permission_missing", "Facebook no otorgó todos los permisos para publicar en páginas.")
        return await self._pages(client, user_token)

    async def _pages(self, client: httpx.AsyncClient, user_token: str) -> list[Account]:
        params = {"fields": "id,name,access_token,tasks", "limit": "100"}
        accounts = {}
        cursors = set()
        while True:
            data = await json_request(
                client, "GET", f"{self.graph}/me/accounts", params=params, headers=_bearer(user_token),
            )
            for row in _rows(data):
                tasks = row.get("tasks")
                if not isinstance(tasks, list) or not any(task in PAGE_PUBLISH_TASKS for task in tasks):
                    continue
                external_id = _value(row, "id")
                token = _value(row, "access_token")
                if external_id is not None and token is not None:
                    accounts[external_id] = Account(
                        external_id, _value(row, "name") or external_id, "page", Credentials(token),
                    )
            next_cursor = _next_cursor(data)
            if not next_cursor or next_cursor in cursors:
                return list(accounts.values())
            cursors.add(next_cursor)
            # Pass only the cursor. Pagination URLs can contain an access token.
            params["after"] = next_cursor

    async def refresh(self, client: httpx.AsyncClient, credentials: Credentials) -> Credentials:
        raise ProviderError(
            "reauthorization_required", "Volvé a conectar la página de Facebook para renovar la autorización.",
            reconnect=True,
        )

    def validate(self, account_kind: str, format: str, text: str, content_type: str | None) -> None:
        if account_kind != "page":
            raise _kind_error()
        if content_type not in self.formats.get(format, ()):
            raise ProviderError("invalid_format", "Facebook requiere contenido compatible con el formato de la página.")
        if content_type is None and not text.strip():
            raise ProviderError("empty_post", "La publicación de Facebook necesita texto o un archivo.")
        if format == "story" and text.strip():
            raise ProviderError("story_caption_unsupported", "Incluí el texto de la historia dentro de la imagen o del video.")

    async def publish(self, client: httpx.AsyncClient, account: Account, content: Content) -> Result:
        media = content.media
        self.validate(account.kind, content.format, content.text, media.content_type if media else None)
        page_url = f"{self.graph}/{account.external_id}"
        token = account.credentials.access_token
        if content.format == "story" and media is not None:
            return await self._story(client, page_url, token, media)
        if media is None:
            endpoint = f"{page_url}/feed"
            options = {"json": {"message": content.text}}
        elif media.content_type == MP4:
            endpoint = f"{FACEBOOK_VIDEO}/{self.version}/{account.external_id}/videos"
            options = {"files": {"file_url": (None, media.url), "description": (None, content.text)}}
        else:
            endpoint = f"{page_url}/photos"
            options = {"json": {"url": media.url, "caption": content.text}}
        data = await json_request(
            client, "POST", endpoint, headers=_bearer(token), publishing=True, **options,
        )
        post_id = _value(data, "post_id") or _required(data, "id", publishing=True)
        link = await _permalink(client, f"{self.graph}/{post_id}", token, "permalink_url")
        if link and link.startswith("/") and not link.startswith("//"):
            link = f"https://www.facebook.com{link}"
        return Result(post_id, link)

    async def _story(self, client: httpx.AsyncClient, page_url: str, token: str, media: Media) -> Result:
        headers = _bearer(token)
        if media.content_type == MP4:
            endpoint = f"{page_url}/video_stories"
            started = await json_request(client, "POST", endpoint, headers=headers, json={"upload_phase": "start"})
            video_id = _required(started, "video_id")
            upload_url = _required(started, "upload_url")
            try:
                upload_target = httpx.URL(upload_url)
            except httpx.InvalidURL:
                raise ProviderError("invalid_provider_response", "Facebook devolvió una URL de carga inesperada.") from None
            if upload_target.scheme != "https" or upload_target.host != "rupload.facebook.com":
                raise ProviderError("invalid_provider_response", "Facebook devolvió una URL de carga inesperada.")
            uploaded = await json_request(client, "POST", upload_url, follow_redirects=False, headers={
                "Authorization": f"OAuth {token}", "file_url": media.url,
            })
            if uploaded.get("success") is not True:
                raise ProviderError("media_upload_failed", "Facebook no confirmó la carga del video.")
            payload = {"upload_phase": "finish", "video_id": video_id}
        else:
            uploaded = await json_request(
                client, "POST", f"{page_url}/photos", headers=headers, json={"url": media.url, "published": False},
            )
            endpoint = f"{page_url}/photo_stories"
            payload = {"photo_id": _required(uploaded, "id")}
        data = await json_request(client, "POST", endpoint, headers=headers, json=payload, publishing=True)
        success = data.get("success")
        if success is False:
            raise ProviderError("story_publish_failed", "Facebook rechazó la publicación de la historia.")
        if success is not True:
            raise ProviderError(
                "invalid_provider_response", "Facebook no confirmó la publicación de la historia.", unknown=True,
            )
        story_id = _required(data, "post_id", publishing=True)
        try:
            stories = await json_request(client, "GET", f"{page_url}/stories", headers=headers)
        except ProviderError:
            return Result(story_id)
        for story in _rows(stories):
            if _value(story, "post_id") == story_id:
                return Result(story_id, _value(story, "url"))
        return Result(story_id)


class InstagramProvider:
    platform = "instagram"
    formats = {"post": (JPEG,), "reel": (MP4,), "story": (JPEG, MP4)}
    refresh_before_seconds = 7 * 24 * 60 * 60

    def __init__(self, config: Mapping[str, str]):
        self.client_id = config.get("INSTAGRAM_CLIENT_ID", "")
        self.client_secret = config.get("INSTAGRAM_CLIENT_SECRET", "")
        self.config_id = config.get("INSTAGRAM_CONFIG_ID", "").strip()
        self.business_account_ids = instagram_business_account_ids(config)
        self.version = config.get("META_API_VERSION") or "v27.0"
        self.graph = f"{INSTAGRAM}/{self.version}"
        self.unified_graph = f"{FACEBOOK}/{self.version}"

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self.client_secret) and (
            not self.config_id or (self.config_id.isascii() and self.config_id.isdecimal())
        )

    def authorization_url(self, redirect_uri: str, state: str, verifier: str) -> str:
        params = {"client_id": self.client_id, "redirect_uri": redirect_uri, "state": state, "response_type": "code"}
        if self.config_id:
            params.update(config_id=self.config_id, display="popup", override_default_response_type="true", prompt="login")
            return f"https://www.facebook.com/dialog/oauth?{urlencode(params)}"
        params.update(enable_fb_login="0", force_reauth="true", scope=",".join(INSTAGRAM_SCOPES))
        return f"https://www.instagram.com/oauth/authorize?{urlencode(params)}"

    async def exchange(
        self, client: httpx.AsyncClient, code: str, redirect_uri: str, verifier: str,
    ) -> list[Account]:
        if self.config_id:
            return await self._exchange_unified(client, code, redirect_uri)
        data = await json_request(client, "POST", "https://api.instagram.com/oauth/access_token", data={
            "client_id": self.client_id, "client_secret": self.client_secret, "redirect_uri": redirect_uri,
            "grant_type": "authorization_code", "code": code.removesuffix("#_"),
        })
        short_lived = _instagram_record(data)
        permissions = short_lived.get("permissions")
        if isinstance(permissions, str):
            permissions = permissions.replace(",", " ").split()
        if isinstance(permissions, list) and not all(scope in permissions for scope in INSTAGRAM_SCOPES):
            raise ProviderError("permission_missing", "Instagram no otorgó permiso para publicar en esta cuenta.")
        data = await json_request(client, "GET", f"{INSTAGRAM}/access_token", params={
            "grant_type": "ig_exchange_token", "client_secret": self.client_secret,
            "access_token": _required(short_lived, "access_token"),
        })
        credentials = _instagram_credentials(data)
        profile = await json_request(
            client, "GET", f"{self.graph}/me", headers=_bearer(credentials.access_token),
            params={"fields": "user_id,username,account_type"},
        )
        profile = _instagram_record(profile)
        kind = {"business": "business", "media_creator": "creator", "creator": "creator"}.get(
            (_value(profile, "account_type") or "").lower(), "professional",
        )
        return [Account(_required(profile, "user_id"), _required(profile, "username"), kind, credentials)]

    async def _exchange_unified(self, client: httpx.AsyncClient, code: str, redirect_uri: str) -> list[Account]:
        token_data = await json_request(
            client, "GET", f"{self.unified_graph}/oauth/access_token", follow_redirects=False, params={
                "client_id": self.client_id, "client_secret": self.client_secret,
                "code": code, "redirect_uri": redirect_uri,
            },
        )
        token = _required(token_data, "access_token")
        expires_at = _instagram_expiration(token_data, can_be_permanent=True)
        headers = _bearer(token)
        user = await json_request(
            client, "GET", f"{self.unified_graph}/me", headers=headers, params={"fields": "client_business_id"},
        )
        credentials = Credentials(
            token, expires_at=expires_at, meta_config_id=self.config_id,
            meta_business_id=_required(user, "client_business_id"), refresh_before_seconds=0,
        )
        accounts = {}
        cursors = set()
        params = {"fields": "id,username"}
        url = f"{self.unified_graph}/me/assigned_instagram_accounts"
        while True:
            data = await json_request(client, "GET", url, headers=headers, params=params)
            for row in _rows(data):
                external_id, name = _value(row, "id"), _value(row, "username")
                if external_id is not None and name is not None:
                    # The Unified Login IG User node does not expose the account type.
                    kind = "business" if external_id in self.business_account_ids else "professional"
                    accounts[external_id] = Account(external_id, name, kind, credentials)
            next_cursor = _next_cursor(data)
            if not next_cursor or next_cursor in cursors:
                return list(accounts.values())
            cursors.add(next_cursor)
            params["after"] = next_cursor

    async def refresh(self, client: httpx.AsyncClient, credentials: Credentials) -> Credentials:
        if credentials.meta_config_id or (credentials.expires_at is not None and credentials.expires_at <= time.time()):
            raise ProviderError("reauthorization_required", "Volvé a conectar la cuenta de Instagram.", reconnect=True)
        data = await json_request(client, "GET", f"{INSTAGRAM}/refresh_access_token", params={
            "grant_type": "ig_refresh_token", "access_token": credentials.access_token,
        })
        return _instagram_credentials(data)

    def validate(self, account_kind: str, format: str, text: str, content_type: str | None) -> None:
        if format == "story" and account_kind != "business":
            raise ProviderError("unsupported_account", "Las historias de Instagram requieren una cuenta Business verificada.")
        if content_type not in self.formats.get(format, ()):
            raise ProviderError("invalid_format", "Instagram requiere una imagen JPEG o un video MP4, según el formato.")
        if format == "story" and text.strip():
            raise ProviderError("story_caption_unsupported", "Incluí el texto de la historia dentro de la imagen o del video.")
        if len(text) > 2200:
            raise ProviderError("caption_too_long", "El texto de Instagram admite hasta 2200 caracteres.")

    async def publish(self, client: httpx.AsyncClient, account: Account, content: Content) -> Result:
        media = content.media
        self.validate(account.kind, content.format, content.text, media.content_type if media else None)
        assert media is not None
        token = account.credentials.access_token
        headers = _bearer(token)
        graph = self.unified_graph if account.credentials.meta_config_id else self.graph
        account_url = f"{graph}/{account.external_id}"
        payload = {"video_url" if media.content_type == MP4 else "image_url": media.url}
        if content.format == "reel":
            payload["media_type"] = "REELS"
        elif content.format == "story":
            payload["media_type"] = "STORIES"
        if content.text.strip():
            payload["caption"] = content.text
        data = await json_request(client, "POST", f"{account_url}/media", headers=headers, json=payload)
        container_id = _required(data, "id")
        await self._wait_for_container(client, graph, container_id, token)
        data = await json_request(
            client, "POST", f"{account_url}/media_publish", headers=headers,
            json={"creation_id": container_id}, publishing=True,
        )
        post_id = _required(data, "id", publishing=True)
        link = await _permalink(client, f"{graph}/{post_id}", token, "permalink")
        return Result(post_id, link)

    async def _wait_for_container(self, client: httpx.AsyncClient, graph: str, container_id: str, token: str) -> None:
        for attempt in range(5):
            if attempt:
                await asyncio.sleep(60)
            data = await json_request(
                client, "GET", f"{graph}/{container_id}", headers=_bearer(token),
                params={"fields": "status_code"},
            )
            status = data.get("status_code")
            if status == "FINISHED":
                return
            if status == "ERROR":
                raise ProviderError("media_rejected", "Instagram no pudo procesar el archivo.")
            if status == "EXPIRED":
                raise ProviderError("media_container_expired", "Venció la carga de Instagram.", retry_after=15)
            if status != "IN_PROGRESS":
                raise ProviderError("invalid_provider_response", "Instagram devolvió un estado de carga inesperado.")
        raise ProviderError("media_processing_timeout", "Instagram sigue procesando el archivo.", retry_after=60)
