"""OAuth and organic posting for LinkedIn organization Pages."""

import asyncio
import re
import time
from collections.abc import Mapping
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import httpx

from .base import Account, Content, Credentials, Media, ProviderError, Result, json_request, request

API = "https://api.linkedin.com/rest"
OAUTH = "https://www.linkedin.com/oauth/v2"
SCOPES = "rw_organization_admin w_organization_social"
ORG_URN = re.compile(r"urn:li:organization:([0-9]+)")
COMMENTARY_TOKEN = re.compile(r"#\w+|[|{}@\[\]()<>#\\*_~]")


class LinkedInProvider:
    platform = "linkedin"
    formats = {"post": (None, "image/jpeg", "image/png", "video/mp4")}

    def __init__(self, config: Mapping[str, str]):
        self.client_id = config.get("LINKEDIN_CLIENT_ID", "")
        self.client_secret = config.get("LINKEDIN_CLIENT_SECRET", "")
        self.api_version = config.get("LINKEDIN_API_VERSION") or "202611"

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self.client_secret)

    def authorization_url(self, redirect_uri: str, state: str, verifier: str) -> str:
        query = urlencode({
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": SCOPES,
            "state": state,
        })
        return f"{OAUTH}/authorization?{query}"

    async def exchange(
        self, client: httpx.AsyncClient, code: str, redirect_uri: str, verifier: str,
    ) -> list[Account]:
        response = await json_request(
            client, "POST", f"{OAUTH}/accessToken",
            data={
                "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                "client_id": self.client_id, "client_secret": self.client_secret,
            },
        )
        access_token = response.get("access_token")
        expires_in = response.get("expires_in")
        if not isinstance(access_token, str) or not access_token:
            raise ProviderError("invalid_response", "LinkedIn no devolvió un token de acceso.")
        # A single member grant can authorize several Pages. Until the app stores the grant
        # separately from its Page associations, each Page reconnects when its token expires.
        credentials = Credentials(
            access_token=access_token,
            expires_at=time.time() + expires_in if isinstance(expires_in, (int, float)) else None,
        )
        return await self._discover_pages(client, credentials)

    async def _discover_pages(
        self, client: httpx.AsyncClient, credentials: Credentials,
    ) -> list[Account]:
        headers = self._headers(credentials)
        organizations = {}
        start = 0
        while True:
            response = await json_request(
                client, "GET", f"{API}/organizationAcls", headers=headers,
                params={"q": "roleAssignee", "role": "ADMINISTRATOR", "state": "APPROVED", "start": start},
            )
            for entry in response.get("elements", []):
                if entry.get("role") != "ADMINISTRATOR" or entry.get("state") != "APPROVED":
                    continue
                urn = entry.get("organization") or entry.get("organizationTarget")
                match = ORG_URN.fullmatch(urn) if isinstance(urn, str) else None
                if match:
                    organizations[urn] = match.group(1)
            next_link = next(
                (link.get("href") for link in response.get("paging", {}).get("links", [])
                 if link.get("rel") == "next"),
                None,
            )
            if not next_link:
                break
            page_start = parse_qs(urlsplit(next_link).query).get("start", [""])[0]
            if not page_start.isdecimal() or int(page_start) <= start:
                raise ProviderError("invalid_response", "LinkedIn devolvió una paginación inválida.")
            start = int(page_start)

        accounts = []
        for urn, organization_id in organizations.items():
            response = await json_request(client, "GET", f"{API}/organizations/{organization_id}", headers=headers)
            name = response.get("localizedName") or f"Página {organization_id}"
            accounts.append(Account(urn, name, "page", credentials))
        return accounts

    async def refresh(self, client: httpx.AsyncClient, credentials: Credentials) -> Credentials:
        raise ProviderError("reauthorization_required", "Volvé a conectar la página de LinkedIn.", reconnect=True)

    def validate(self, account_kind: str, format: str, text: str, content_type: str | None) -> None:
        if account_kind != "page" or format not in self.formats or content_type not in self.formats[format]:
            raise ProviderError("unsupported_format", "LinkedIn admite posts de texto, imagen JPG/PNG o video MP4.")
        if not text.strip() and not content_type:
            raise ProviderError("empty_post", "El post de LinkedIn necesita texto o un archivo multimedia.")

    async def publish(
        self, client: httpx.AsyncClient, account: Account, content: Content,
    ) -> Result:
        media = content.media
        self.validate(account.kind, content.format, content.text, media.content_type if media else None)
        if not ORG_URN.fullmatch(account.external_id):
            raise ProviderError("invalid_account", "La conexión de LinkedIn debe identificar una página.")
        headers = self._headers(account.credentials)
        # LinkedIn's little text format treats punctuation as syntax. Keep hashtags active.
        commentary = COMMENTARY_TOKEN.sub(
            lambda token: f"\\{token[0]}" if len(token[0]) == 1 else token[0], content.text,
        )
        body = {
            "author": account.external_id,
            "commentary": commentary,
            "visibility": "PUBLIC",
            "distribution": {"feedDistribution": "MAIN_FEED", "targetEntities": [],
                             "thirdPartyDistributionChannels": []},
            "lifecycleState": "PUBLISHED",
            "isReshareDisabledByAuthor": False,
        }
        if media:
            asset_id = await self._upload(client, headers, account.external_id, media)
            body["content"] = {"media": {"id": asset_id}}
        response = await request(
            client, "POST", f"{API}/posts", publishing=True, headers=headers, json=body,
        )
        post_id = response.headers.get("x-restli-id")
        if not post_id or not re.fullmatch(r"urn:li:(?:share|ugcPost):[0-9]+", post_id):
            raise ProviderError("invalid_response", "LinkedIn no confirmó el ID del post.", unknown=True)
        return Result(post_id, f"https://www.linkedin.com/feed/update/{post_id}/")

    def _headers(self, credentials: Credentials) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {credentials.access_token}",
            "Linkedin-Version": self.api_version,
            "X-Restli-Protocol-Version": "2.0.0",
        }

    async def _upload(
        self, client: httpx.AsyncClient, headers: dict[str, str], owner: str, media: Media,
    ) -> str:
        try:
            size = media.path.stat().st_size
            if not size:
                raise ProviderError("invalid_media", "El archivo para LinkedIn está vacío.")
            if media.content_type == "video/mp4":
                return await self._upload_video(client, headers, owner, media, size)
            response = await json_request(
                client, "POST", f"{API}/images", headers=headers, params={"action": "initializeUpload"},
                json={"initializeUploadRequest": {"owner": owner}},
            )
            upload = response.get("value") or {}
            image_id = self._asset_id(upload.get("image"), "image")
            await self._put_asset(
                client, upload.get("uploadUrl"), media.path.read_bytes(),
                {"Authorization": headers["Authorization"], "Content-Type": media.content_type},
            )
            await self._wait_until_available(client, headers, "images", image_id)
            return image_id
        except OSError:
            raise ProviderError("invalid_media", "No se pudo leer el archivo para LinkedIn.") from None

    async def _upload_video(
        self, client: httpx.AsyncClient, headers: dict[str, str], owner: str, media: Media, size: int,
    ) -> str:
        endpoint = f"{API}/videos"
        response = await json_request(
            client, "POST", endpoint, headers=headers, params={"action": "initializeUpload"},
            json={"initializeUploadRequest": {
                "owner": owner, "fileSizeBytes": size, "uploadCaptions": False, "uploadThumbnail": False,
            }},
        )
        upload = response.get("value") or {}
        video_id = self._asset_id(upload.get("video"), "video")
        etags = []
        offset = 0
        with media.path.open("rb") as source:
            for part in upload.get("uploadInstructions", []):
                first, last = part.get("firstByte"), part.get("lastByte")
                if first != offset or not isinstance(last, int) or not first <= last or first >= size:
                    raise ProviderError("invalid_response", "LinkedIn devolvió rangos de video inválidos.")
                length = min(last + 1, size) - offset
                data = source.read(length)
                if len(data) != length:
                    raise ProviderError("invalid_media", "El archivo cambió mientras se subía a LinkedIn.")
                result = await self._put_asset(
                    client, part.get("uploadUrl"), data, {"Content-Type": "application/octet-stream"},
                )
                etag = result.headers.get("etag", "").strip('"')
                if not etag:
                    raise ProviderError("invalid_response", "LinkedIn no confirmó una parte del video.")
                etags.append(etag)
                offset += length
        if offset != size:
            raise ProviderError("invalid_response", "LinkedIn no devolvió todas las partes del video.")
        await request(
            client, "POST", endpoint, headers=headers, params={"action": "finalizeUpload"},
            json={"finalizeUploadRequest": {
                "video": video_id, "uploadToken": upload.get("uploadToken") or "", "uploadedPartIds": etags,
            }},
        )
        await self._wait_until_available(client, headers, "videos", video_id)
        return video_id

    @staticmethod
    def _asset_id(value: object, kind: str) -> str:
        if not isinstance(value, str) or not re.fullmatch(rf"urn:li:{kind}:[A-Za-z0-9_-]+", value):
            raise ProviderError("invalid_response", "LinkedIn no devolvió un ID para el archivo.")
        return value

    @staticmethod
    async def _put_asset(
        client: httpx.AsyncClient, url: object, content: bytes, headers: dict[str, str],
    ) -> httpx.Response:
        parsed = urlsplit(url) if isinstance(url, str) else None
        if not parsed or parsed.scheme != "https" or parsed.netloc not in {"www.linkedin.com", "www.linkedin.com:443"}:
            raise ProviderError("invalid_response", "LinkedIn no devolvió una URL de carga válida.")
        return await request(client, "PUT", url, headers=headers, content=content, follow_redirects=False)

    @staticmethod
    async def _wait_until_available(
        client: httpx.AsyncClient, headers: dict[str, str], collection: str, asset_id: str,
    ) -> None:
        for attempt in range(24):
            response = await json_request(
                client, "GET", f"{API}/{collection}/{quote(asset_id, safe='')}", headers=headers,
            )
            status = response.get("status")
            if status == "AVAILABLE":
                return
            if status not in {"PROCESSING", "WAITING_UPLOAD"}:
                raise ProviderError("media_processing_failed", "LinkedIn no pudo procesar el archivo.")
            await asyncio.sleep(min(2 + attempt, 5))
        raise ProviderError("media_processing_timeout", "LinkedIn todavía está procesando el archivo.", retry_after=60)
