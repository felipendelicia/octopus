import json
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from octopus.config import Settings, instagram_business_account_ids
from octopus.providers.base import Account, Credentials


MCP_OAUTH_SCOPE = "mcp"

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS oauth_flows (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
    platform TEXT NOT NULL, status TEXT NOT NULL, expires_at REAL NOT NULL,
    ticket_hash TEXT UNIQUE, state_hash TEXT UNIQUE, browser_hash TEXT,
    verifier BLOB, candidates BLOB, error TEXT
);
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
    platform TEXT NOT NULL, external_id TEXT NOT NULL, name TEXT NOT NULL,
    kind TEXT NOT NULL, credentials BLOB, state TEXT NOT NULL,
    UNIQUE(project_id, platform, external_id), UNIQUE(project_id, id)
);
CREATE TABLE IF NOT EXISTS media (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
    content_type TEXT NOT NULL, size INTEGER NOT NULL, UNIQUE(project_id, id)
);
CREATE TABLE IF NOT EXISTS publications (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id),
    idempotency_key TEXT NOT NULL, request_hash TEXT NOT NULL,
    created_at REAL NOT NULL, scheduled_at REAL, confirmed_at REAL,
    UNIQUE(project_id, idempotency_key), UNIQUE(project_id, id)
);
CREATE INDEX IF NOT EXISTS publications_project_created ON publications(project_id, created_at DESC);
CREATE TABLE IF NOT EXISTS deliveries (
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, publication_id TEXT NOT NULL,
    account_id TEXT NOT NULL, format TEXT NOT NULL, text TEXT NOT NULL, media_id TEXT,
    status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt REAL, started_at REAL, external_id TEXT, url TEXT, error TEXT, error_message TEXT,
    FOREIGN KEY(project_id, publication_id) REFERENCES publications(project_id, id),
    FOREIGN KEY(project_id, account_id) REFERENCES accounts(project_id, id),
    FOREIGN KEY(project_id, media_id) REFERENCES media(project_id, id)
);
CREATE INDEX IF NOT EXISTS deliveries_publication ON deliveries(publication_id);
CREATE INDEX IF NOT EXISTS deliveries_account ON deliveries(account_id, status);
CREATE INDEX IF NOT EXISTS deliveries_queue ON deliveries(status, next_attempt);
CREATE TABLE IF NOT EXISTS mcp_oauth_clients (
    id TEXT PRIMARY KEY, redirect_uris TEXT NOT NULL, auth_method TEXT NOT NULL,
    secret_hash TEXT, can_refresh INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_oauth_requests (
    client_id TEXT NOT NULL REFERENCES mcp_oauth_clients(id), state_hash TEXT NOT NULL,
    state BLOB NOT NULL, csrf_hash TEXT UNIQUE, browser_hash TEXT, expires_at REAL NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id), redirect_uri TEXT NOT NULL,
    resource TEXT NOT NULL, challenge TEXT NOT NULL,
    PRIMARY KEY(client_id, state_hash)
);
CREATE TABLE IF NOT EXISTS mcp_oauth_codes (
    code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES mcp_oauth_clients(id),
    project_id TEXT NOT NULL REFERENCES projects(id), project_key_hash TEXT NOT NULL,
    redirect_uri TEXT NOT NULL, resource TEXT NOT NULL, challenge TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_oauth_sessions (
    id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES mcp_oauth_clients(id),
    project_id TEXT NOT NULL REFERENCES projects(id), project_key_hash TEXT NOT NULL,
    resource TEXT NOT NULL, scope TEXT NOT NULL, access_hash TEXT NOT NULL UNIQUE,
    access_expires_at REAL NOT NULL, refresh_hash TEXT UNIQUE, refresh_expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_oauth_spent_refresh (
    token_hash TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES mcp_oauth_sessions(id) ON DELETE CASCADE,
    rotated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS mcp_oauth_spent_session ON mcp_oauth_spent_refresh(session_id);
"""


class Store:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.path = settings.data_dir / "octopus.sqlite3"
        self.media_dir = settings.data_dir / "media"
        self.cipher = settings.token_cipher()
        self.instagram_business_ids = instagram_business_account_ids(settings.provider_config)

    def initialize(self) -> None:
        self.media_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)

    @contextmanager
    def connect(self, *, write: bool = False):
        conn = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if write:
                conn.commit()
        finally:
            conn.close()

    def encrypt(self, value) -> bytes:
        return self.cipher.encrypt(json.dumps(value, ensure_ascii=False).encode())

    def decrypt(self, value: bytes):
        return json.loads(self.cipher.decrypt(value))

    def settings_url(self, path: str) -> str:
        return self.settings.public_url + path

    def media_path(self, media_id: str) -> Path:
        return self.media_dir / media_id

    def mcp_oauth_project(self, access_token: str) -> str | None:
        project_id = self.settings.mcp_oauth_project_id
        if not project_id or not access_token.startswith("mcp_at_") or len(access_token) != 50:
            return None
        with self.connect() as conn:
            row = conn.execute(
                """SELECT s.project_id FROM mcp_oauth_sessions s JOIN projects p ON p.id=s.project_id
                   WHERE s.access_hash=? AND s.project_id=? AND s.resource=? AND s.scope=?
                     AND s.project_key_hash=p.key_hash AND s.access_expires_at>?""",
                (self.settings.digest("mcp-access", access_token), project_id,
                 self.settings_url("/mcp"), MCP_OAUTH_SCOPE, time.time()),
            ).fetchone()
        return row["project_id"] if row else None

    def save_account(self, conn, project_id: str, platform: str, account: Account, account_id: str) -> dict:
        row = conn.execute(
            """INSERT INTO accounts (id, project_id, platform, external_id, name, kind, credentials, state)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'connected')
               ON CONFLICT(project_id, platform, external_id) DO UPDATE SET
                   name=excluded.name, kind=excluded.kind, credentials=excluded.credentials, state='connected'
               RETURNING id, platform, external_id, name, kind, state""",
            (account_id, project_id, platform, account.external_id, account.name,
             account.kind, self.encrypt(asdict(account.credentials))),
        ).fetchone()
        return dict(row)

    def account_kind(self, row: sqlite3.Row, credentials: Credentials | None = None) -> str:
        kind = row["kind"]
        if row["platform"] != "instagram" or kind not in {"business", "professional"}:
            return kind
        if row["external_id"] in self.instagram_business_ids:
            return "business"
        if kind == "business" and (credentials or self._load_credentials(row)).meta_config_id:
            return "professional"
        return kind

    def _load_credentials(self, row: sqlite3.Row) -> Credentials:
        return Credentials(**self.decrypt(row["credentials"]))

    def load_account(self, row) -> Account:
        credentials = self._load_credentials(row)
        return Account(row["external_id"], row["name"], self.account_kind(row, credentials), credentials)
