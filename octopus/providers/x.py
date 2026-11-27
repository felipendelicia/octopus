"""OAuth and organic posting for a connected X account."""

import asyncio
import base64
import hashlib
import time
from collections.abc import Mapping
from urllib.parse import urlencode

import httpx

from .base import Account, Content, Credentials, Media, ProviderError, Result, json_request, request

API = "https://api.x.com/2"
SCOPES = "tweet.read tweet.write users.read media.write offline.access"
VIDEO_CHUNK_SIZE = 4 * 1024 * 1024
IMAGE_MAX_SIZE = 5 * 1024 * 1024


class XProvider:
    platform = "x"
    formats = {"post": (None, "image/jpeg", "image/png", "video/mp4")}

    def __init__(self, config: Mapping[str, str]):
        self.client_id = config.get("X_CLIENT_ID", "")
        self.client_secret = config.get("X_CLIENT_SECRET", "")

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self.client_secret)

    def authorization_url(self, redirect_uri: str, state: str, verifier: str) -> str:
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        query = urlencode({
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": SCOPES,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        return f"https://x.com/i/oauth2/authorize?{query}"

    async def exchange(
        self, client: httpx.AsyncClient, code: str, redirect_uri: str, verifier: str,
    ) -> list[Account]:
        credentials = await self._token(client, {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        })
        response = await json_request(
            client, "GET", f"{API}/users/me",
            headers={"Authorization": f"Bearer {credentials.access_token}"},
        )
        user = response.get("data") or {}
        user_id, username = user.get("id"), user.get("username")
        if not isinstance(user_id, str) or not isinstance(username, str) or not user_id or not username:
            raise ProviderError("invalid_response", "X no identificó la cuenta autorizada.")
        return [Account(user_id, f"@{username}", "account", credentials)]

    async def refresh(self, client: httpx.AsyncClient, credentials: Credentials) -> Credentials:
        if not credentials.refresh_token:
            raise ProviderError("reauthorization_required", "Volvé a conectar la cuenta de X.", reconnect=True)
        return await self._token(client, {
            "grant_type": "refresh_token", "refresh_token": credentials.refresh_token,
        })

    async def _token(self, client: httpx.AsyncClient, data: dict[str, str]) -> Credentials:
        response = await json_request(
            client, "POST", f"{API}/oauth2/token",
            auth=httpx.BasicAuth(self.client_id, self.client_secret),
            data=data,
        )
        access_token = response.get("access_token")
        refresh_token = response.get("refresh_token")
        expires_in = response.get("expires_in")
        if not isinstance(access_token, str) or not access_token:
            raise ProviderError("invalid_response", "X no devolvió un token de acceso.")
        return Credentials(
            access_token=access_token,
            refresh_token=refresh_token if isinstance(refresh_token, str) and refresh_token else data.get("refresh_token"),
            expires_at=time.time() + expires_in if isinstance(expires_in, (int, float)) else None,
        )

    def validate(self, account_kind: str, format: str, text: str, content_type: str | None) -> None:
        if account_kind != "account" or format not in self.formats or content_type not in self.formats[format]:
            raise ProviderError("unsupported_format", "X admite posts de texto, imagen JPG/PNG o video MP4.")
        if not text.strip() and not content_type:
            raise ProviderError("empty_post", "El post de X necesita texto o un archivo multimedia.")

    async def publish(
        self, client: httpx.AsyncClient, account: Account, content: Content,
    ) -> Result:
        media = content.media
        self.validate(account.kind, content.format, content.text, media.content_type if media else None)
        headers = {"Authorization": f"Bearer {account.credentials.access_token}"}
        body = {}
        if content.text.strip():
            body["text"] = content.text
        if media:
            body["media"] = {"media_ids": [await self._upload(client, headers, media)]}
        response = await json_request(
            client, "POST", f"{API}/tweets", publishing=True, headers=headers, json=body,
        )
        post = response.get("data")
        post_id = post.get("id") if isinstance(post, dict) else None
        if not isinstance(post_id, str) or not post_id.isdigit():
            raise ProviderError("invalid_response", "X no confirmó el ID del post.", unknown=True)
        return Result(post_id, f"https://x.com/i/web/status/{post_id}")

    async def _upload(self, client: httpx.AsyncClient, headers: dict[str, str], media: Media) -> str:
        try:
            size = media.path.stat().st_size
            if not size:
                raise ProviderError("invalid_media", "El archivo para X está vacío.")
            if media.content_type == "video/mp4":
                return await self._upload_video(client, headers, media, size)
            if size > IMAGE_MAX_SIZE:
                raise ProviderError("invalid_media", "X admite imágenes de hasta 5 MB.")
            with media.path.open("rb") as source:
                response = await json_request(
                    client, "POST", f"{API}/media/upload",
                    headers=headers, data={"media_category": "tweet_image"},
                    files={"media": (media.path.name, source, media.content_type)},
                )
            media_id = (response.get("data") or {}).get("id")
            if not isinstance(media_id, str) or not media_id.isdigit():
                raise ProviderError("invalid_response", "X no devolvió un ID para la imagen.")
            return media_id
        except OSError:
            raise ProviderError("invalid_media", "No se pudo leer el archivo para X.") from None

    async def _upload_video(
        self, client: httpx.AsyncClient, headers: dict[str, str], media: Media, size: int,
    ) -> str:
        upload_url = f"{API}/media/upload"
        response = await json_request(
            client, "POST", f"{upload_url}/initialize",
            headers=headers,
            json={"total_bytes": size, "media_type": media.content_type, "media_category": "tweet_video"},
        )
        media_id = (response.get("data") or {}).get("id")
        if not isinstance(media_id, str) or not media_id.isdigit():
            raise ProviderError("invalid_response", "X no devolvió un ID para el video.")
        with media.path.open("rb") as source:
            for segment, chunk in enumerate(iter(lambda: source.read(VIDEO_CHUNK_SIZE), b"")):
                await request(
                    client, "POST", f"{upload_url}/{media_id}/append",
                    headers=headers, data={"segment_index": str(segment)},
                    files={"media": (media.path.name, chunk, media.content_type)},
                )
        response = await json_request(client, "POST", f"{upload_url}/{media_id}/finalize", headers=headers)
        processing = (response.get("data") or {}).get("processing_info")
        deadline = time.monotonic() + 120
        for _ in range(30):
            if not processing or processing.get("state") == "succeeded":
                return media_id
            if processing.get("state") not in {"pending", "in_progress"}:
                raise ProviderError("media_processing_failed", "X no pudo procesar el video.")
            delay = processing.get("check_after_secs", 1)
            delay = max(0, delay) if isinstance(delay, (int, float)) else 1
            if time.monotonic() + delay >= deadline:
                break
            await asyncio.sleep(delay)
            response = await json_request(
                client, "GET", upload_url, headers=headers,
                params={"command": "STATUS", "media_id": media_id},
            )
            processing = (response.get("data") or {}).get("processing_info")
        raise ProviderError("media_processing_timeout", "X todavía está procesando el video.", retry_after=60)
