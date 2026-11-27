import asyncio
import logging
import sqlite3
import time
from dataclasses import asdict, replace

import httpx

from octopus.providers.base import Content, Media, Provider, ProviderError
from octopus.store import Store


logger = logging.getLogger(__name__)
JOB_TIMEOUT = 8 * 60
LEASE_DURATION = JOB_TIMEOUT + 60
MAX_IN_FLIGHT = 4


def signed_media_url(store: Store, media_id: str) -> str:
    expiry = int(time.time()) + 12 * 60 * 60
    signature = store.settings.digest("media", f"{media_id}.{expiry}")
    return store.settings_url(f"/media/{media_id}?expires={expiry}&signature={signature}")


class PublicationWorker:
    def __init__(self, store: Store, providers: dict[str, Provider]):
        self.store = store
        self.providers = providers

    def claim(self):
        now = time.time()
        with self.store.connect(write=True) as conn:
            conn.execute(
                """UPDATE deliveries SET status='unknown', error='worker_interrupted',
                   error_message='El proceso se interrumpió. Revisá la red antes de volver a publicar.'
                   WHERE status='publishing' AND started_at < ?""",
                (now - LEASE_DURATION,),
            )
            row = conn.execute(
                """SELECT d.*, a.platform FROM deliveries d JOIN accounts a ON a.id=d.account_id
                   WHERE d.status='queued' AND d.next_attempt <= ? AND NOT EXISTS (
                       SELECT 1 FROM deliveries active JOIN accounts target ON target.id=active.account_id
                       WHERE target.platform=a.platform AND target.external_id=a.external_id
                           AND active.status='publishing'
                   ) ORDER BY d.next_attempt, d.id LIMIT 1""",
                (now,),
            ).fetchone()
            if row is not None:
                conn.execute(
                    """UPDATE deliveries SET status='publishing', attempts=attempts+1,
                       started_at=?, error=NULL, error_message=NULL WHERE id=?""",
                    (now, row["id"]),
                )
        return row

    async def run(self) -> None:
        async with httpx.AsyncClient(timeout=45, follow_redirects=False, trust_env=False) as client:
            await asyncio.gather(*(self.consume(client) for _ in range(MAX_IN_FLIGHT)))

    async def consume(self, client: httpx.AsyncClient) -> None:
        while True:
            try:
                job = self.claim()
                if job is not None:
                    await self.process(client, job)
                    continue
            except sqlite3.Error:
                logger.error("Error de base de datos en el proceso de publicación.")
            await asyncio.sleep(self.store.settings.worker_interval)

    async def process(self, client: httpx.AsyncClient, job) -> None:
        with self.store.connect() as conn:
            account_row = conn.execute(
                "SELECT * FROM accounts WHERE project_id=? AND id=?", (job["project_id"], job["account_id"]),
            ).fetchone()
            media_row = conn.execute(
                "SELECT * FROM media WHERE project_id=? AND id=?", (job["project_id"], job["media_id"]),
            ).fetchone()
        credential_blob = account_row["credentials"] if account_row else None
        try:
            async with asyncio.timeout(JOB_TIMEOUT):
                if account_row is None or account_row["state"] != "connected":
                    raise ProviderError("account_unavailable", "Volvé a conectar la cuenta antes de publicar.")
                provider = self.providers.get(job["platform"])
                if provider is None or not provider.configured:
                    raise ProviderError("provider_unconfigured", "La conexión con esta red dejó de estar configurada.")
                account = self.store.load_account(account_row)
                expires_at = account.credentials.expires_at
                refresh_before = account.credentials.refresh_before_seconds
                if refresh_before is None:
                    refresh_before = getattr(provider, "refresh_before_seconds", 60)
                if expires_at is not None and expires_at <= time.time() + refresh_before:
                    credentials = await provider.refresh(client, account.credentials)
                    new_blob = self.store.encrypt(asdict(credentials))
                    with self.store.connect(write=True) as conn:
                        saved = conn.execute(
                            "UPDATE accounts SET credentials=? WHERE id=? AND credentials=? AND state='connected'",
                            (new_blob, job["account_id"], credential_blob),
                        ).rowcount
                    if not saved:
                        raise ProviderError("account_changed", "La cuenta cambió durante la actualización. Volvé a preparar el envío.")
                    credential_blob = new_blob
                    account = replace(account, credentials=credentials)
                media = None
                if media_row:
                    path = self.store.media_path(media_row["id"])
                    if not path.is_file():
                        raise ProviderError("media_missing", "El archivo adjunto no está disponible.")
                    media = Media(path, media_row["content_type"], signed_media_url(self.store, media_row["id"]))
                provider.validate(account.kind, job["format"], job["text"], media.content_type if media else None)
                result = await provider.publish(client, account, Content(job["format"], job["text"], media))
        except ProviderError as error:
            self.record_error(job, error, credential_blob)
        except TimeoutError:
            self.record_error(job, ProviderError("publication_timeout", "Se agotó el tiempo. Revisá la red antes de volver a publicar.", unknown=True), credential_blob)
        except asyncio.CancelledError:
            self.record_error(job, ProviderError("worker_interrupted", "El proceso se interrumpió. Revisá la red antes de volver a publicar.", unknown=True), credential_blob)
            raise
        except Exception as error:
            logger.error("Error interno en publicación %s (%s)", job["id"], type(error).__name__)
            self.record_error(job, ProviderError("internal_error", "Ocurrió un error interno. Revisá la red antes de volver a publicar.", unknown=True), credential_blob)
        else:
            with self.store.connect(write=True) as conn:
                conn.execute(
                    "UPDATE deliveries SET status='published', external_id=?, url=? WHERE id=? AND status='publishing'",
                    (result.external_id, result.url, job["id"]),
                )

    def record_error(self, job, error: ProviderError, credential_blob: bytes | None) -> None:
        next_attempt = None
        state = "unknown" if error.unknown else "failed"
        if not error.unknown and error.retry_after is not None and job["attempts"] < 3:
            state = "queued"
            next_attempt = time.time() + max(error.retry_after, 5 * (2 ** job["attempts"]))
        with self.store.connect(write=True) as conn:
            conn.execute(
                """UPDATE deliveries SET status=?, next_attempt=?, error=?, error_message=?
                   WHERE id=? AND status='publishing'""",
                (state, next_attempt, error.code, str(error), job["id"]),
            )
            if error.reconnect and credential_blob:
                conn.execute(
                    "UPDATE accounts SET state='needs_reauth' WHERE id=? AND credentials=? AND state='connected'",
                    (job["account_id"], credential_blob),
                )
