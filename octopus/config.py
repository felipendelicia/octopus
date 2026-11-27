import base64
import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit

from cryptography.fernet import Fernet


def instagram_business_account_ids(config: Mapping[str, str]) -> frozenset[str]:
    configured_ids = config.get("INSTAGRAM_UNIFIED_BUSINESS_ACCOUNT_IDS", "").split(",")
    return frozenset(account_id.strip() for account_id in configured_ids if account_id.strip())


@dataclass(frozen=True)
class Settings:
    admin_key: str
    secret: bytes
    data_dir: Path
    public_url: str
    worker_interval: float
    provider_config: Mapping[str, str]
    mcp_oauth_project_id: str | None = None

    def __post_init__(self) -> None:
        project_id = self.mcp_oauth_project_id
        if project_id is None:
            return
        if re.fullmatch(r"[0-9a-fA-F]{32}", project_id) is None:
            raise ValueError("OCTOPUS_MCP_OAUTH_PROJECT_ID debe ser un ID de proyecto de 32 caracteres hexadecimales.")
        invalid_origin = "OCTOPUS_PUBLIC_URL debe ser un origen HTTPS para habilitar OCTOPUS_MCP_OAUTH_PROJECT_ID."
        public_url = self.public_url.rstrip("/")
        try:
            origin = urlsplit(public_url)
            host = (origin.hostname or "").encode("idna").decode("ascii")
            port = origin.port
        except ValueError as exc:
            raise ValueError(invalid_origin) from exc
        if (
            origin.scheme != "https" or not host or origin.username is not None or origin.password is not None
            or origin.path or port == 0 or any(char in public_url for char in '"?#\\')
            or any(char.isspace() or not char.isprintable() for char in public_url)
        ):
            raise ValueError(invalid_origin)
        if ":" in host:
            host = f"[{host}]"
        authority = host if port in (None, 443) else f"{host}:{port}"
        object.__setattr__(self, "public_url", f"https://{authority}")
        object.__setattr__(self, "mcp_oauth_project_id", project_id.lower())

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        admin = env.get("OCTOPUS_ADMIN_KEY", "")
        if len(admin) < 32 or any(char.isspace() for char in admin):
            raise ValueError("OCTOPUS_ADMIN_KEY debe tener al menos 32 caracteres sin espacios.")
        try:
            secret = bytes.fromhex(env.get("OCTOPUS_SECRET_KEY", ""))
        except ValueError as exc:
            raise ValueError("OCTOPUS_SECRET_KEY debe ser una clave de 32 bytes en hexadecimal.") from exc
        if len(secret) != 32:
            raise ValueError("OCTOPUS_SECRET_KEY debe ser una clave de 32 bytes en hexadecimal.")
        public_url = env.get("OCTOPUS_PUBLIC_URL", "http://localhost:8000").rstrip("/")
        parsed = urlsplit(public_url)
        local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if (
            parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username
            or parsed.password or parsed.path or parsed.query or parsed.fragment
            or (parsed.scheme == "http" and not local)
        ):
            raise ValueError("OCTOPUS_PUBLIC_URL debe ser el origen HTTPS público o un origen HTTP local.")
        interval = float(env.get("OCTOPUS_WORKER_INTERVAL", "1"))
        if not 0 < interval <= 60:
            raise ValueError("OCTOPUS_WORKER_INTERVAL debe estar entre 0 y 60 segundos.")
        provider_config = {
            key: value for key, value in env.items()
            if key.startswith(("X_", "FACEBOOK_", "INSTAGRAM_", "META_", "LINKEDIN_")) and value
        }
        return cls(
            admin, secret, Path(env.get("OCTOPUS_DATA_DIR", "data")).resolve(),
            public_url, interval, provider_config,
            mcp_oauth_project_id=env.get("OCTOPUS_MCP_OAUTH_PROJECT_ID") or None,
        )

    def digest(self, purpose: str, value: str) -> str:
        return hmac.digest(self.secret, f"{purpose}\0{value}".encode(), "sha256").hex()

    def token_cipher(self) -> Fernet:
        key = hashlib.sha256(b"octopus:oauth:storage\0" + self.secret).digest()
        return Fernet(base64.urlsafe_b64encode(key))
