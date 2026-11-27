import math
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Protocol

import httpx


@dataclass(frozen=True)
class Credentials:
    access_token: str
    refresh_token: str | None = None
    expires_at: float | None = None
    meta_config_id: str | None = None
    meta_business_id: str | None = None
    refresh_before_seconds: int | None = None


@dataclass(frozen=True)
class Account:
    external_id: str
    name: str
    kind: str
    credentials: Credentials


@dataclass(frozen=True)
class Media:
    path: Path
    content_type: str
    url: str


@dataclass(frozen=True)
class Content:
    format: str
    text: str
    media: Media | None


@dataclass(frozen=True)
class Result:
    external_id: str
    url: str | None = None


class ProviderError(Exception):
    def __init__(
        self, code: str, message: str, *, unknown: bool = False,
        retry_after: int | None = None, reconnect: bool = False,
    ):
        super().__init__(message)
        self.code = code
        self.unknown = unknown
        self.retry_after = retry_after
        self.reconnect = reconnect


class Provider(Protocol):
    platform: str
    formats: dict[str, tuple[str | None, ...]]

    @property
    def configured(self) -> bool: ...

    def authorization_url(self, redirect_uri: str, state: str, verifier: str) -> str: ...

    async def exchange(self, client: httpx.AsyncClient, code: str, redirect_uri: str, verifier: str) -> list[Account]: ...

    async def refresh(self, client: httpx.AsyncClient, credentials: Credentials) -> Credentials: ...

    def validate(self, account_kind: str, format: str, text: str, content_type: str | None) -> None: ...

    async def publish(self, client: httpx.AsyncClient, account: Account, content: Content) -> Result: ...


def rate_limit_delay(response: httpx.Response) -> int:
    value = response.headers.get("retry-after")
    try:
        if value is not None:
            try:
                return max(1, math.ceil(float(value)))
            except ValueError:
                return max(1, math.ceil((parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()))
        reset = response.headers.get("x-rate-limit-reset")
        if reset is not None:
            return max(1, math.ceil(float(reset) - datetime.now(timezone.utc).timestamp()))
    except (ValueError, OverflowError, TypeError):
        pass
    return 60


async def request(
    client: httpx.AsyncClient, method: str, url: str, *, publishing: bool = False, **kwargs,
) -> httpx.Response:
    try:
        response = await client.request(method, url, **kwargs)
    except httpx.RequestError:
        raise ProviderError(
            "provider_unreachable", "No se recibió respuesta de la red social.",
            unknown=publishing, retry_after=None if publishing else 30,
        ) from None
    status = response.status_code
    if status == 429:
        raise ProviderError("rate_limited", "La red limitó las solicitudes.", retry_after=rate_limit_delay(response))
    if status == 401:
        raise ProviderError("reauthorization_required", "La red rechazó la autorización. Volvé a conectar la cuenta.", reconnect=True)
    if status == 408 or status >= 500:
        raise ProviderError(
            "provider_unavailable", f"La red respondió con HTTP {status}.",
            unknown=publishing, retry_after=None if publishing else 30,
        )
    if not response.is_success:
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            error = body.get("error")
            if isinstance(error, dict) and error.get("code") in (4, 17, 32, 613, 80001, 80002):
                raise ProviderError("rate_limited", "La red limitó las solicitudes.", retry_after=rate_limit_delay(response))
            if (isinstance(error, dict) and error.get("code") in (102, 190)) or error == "invalid_grant":
                raise ProviderError("reauthorization_required", "La autorización venció o fue revocada.", reconnect=True)
        raise ProviderError("provider_rejected", f"La red rechazó la operación (HTTP {status}).")
    return response


async def json_request(
    client: httpx.AsyncClient, method: str, url: str, *, publishing: bool = False, **kwargs,
) -> dict:
    response = await request(client, method, url, publishing=publishing, **kwargs)
    try:
        data = response.json()
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise ProviderError("invalid_provider_response", "La red devolvió una respuesta inesperada.", unknown=publishing)
    return data
