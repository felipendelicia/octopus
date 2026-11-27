import os
import secrets
import tempfile
import time
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from octopus.api import Octopus, Project


router = APIRouter(tags=["Archivos"])
MAX_BYTES = 32 * 1024 * 1024
SUPPORTED = ("image/jpeg", "image/png", "video/mp4")


def valid_signature(content_type: str, prefix: bytes) -> bool:
    if content_type == "image/jpeg":
        return prefix.startswith(b"\xff\xd8\xff")
    if content_type == "image/png":
        return prefix.startswith(b"\x89PNG\r\n\x1a\n")
    return len(prefix) >= 12 and prefix[4:8] == b"ftyp"


@router.post("/v1/media", status_code=201, openapi_extra={
    "requestBody": {"required": True, "content": {
        content_type: {"schema": {"type": "string", "format": "binary"}} for content_type in SUPPORTED
    }},
})
async def upload_media(request: Request, project: Project, service: Octopus) -> dict:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type not in SUPPORTED:
        raise HTTPException(415, "Enviá el archivo como binario con Content-Type image/jpeg, image/png o video/mp4.")
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isascii() or not declared.isdecimal() or len(declared) > 20:
            raise HTTPException(400, "Content-Length inválido.")
        if int(declared) > MAX_BYTES:
            raise HTTPException(413, "El archivo supera los 32 MiB.")
    store = service.store
    media_id = uuid4().hex
    size, prefix = 0, bytearray()
    temp_path = None
    saved_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=store.media_dir, delete=False) as temp:
            temp_path = temp.name
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_BYTES:
                    raise HTTPException(413, "El archivo supera los 32 MiB.")
                if len(prefix) < 12:
                    prefix.extend(chunk[:12 - len(prefix)])
                temp.write(chunk)
        if not valid_signature(content_type, prefix):
            raise HTTPException(422, "El contenido del archivo no coincide con el tipo declarado.")
        saved_path = store.media_path(media_id)
        os.replace(temp_path, saved_path)
        temp_path = None
        with store.connect(write=True) as conn:
            conn.execute(
                "INSERT INTO media (id, project_id, content_type, size) VALUES (?, ?, ?, ?)",
                (media_id, project, content_type, size),
            )
    except BaseException:
        if temp_path is not None:
            os.unlink(temp_path)
        elif saved_path is not None:
            saved_path.unlink(missing_ok=True)
        raise
    return {"id": media_id, "content_type": content_type, "size": size}


@router.get("/v1/media/{media_id}")
def media_metadata(media_id: str, project: Project, service: Octopus) -> dict:
    with service.store.connect() as conn:
        row = conn.execute("SELECT id, content_type, size FROM media WHERE id=? AND project_id=?", (media_id, project)).fetchone()
    if row is None:
        raise HTTPException(404, "Archivo inexistente.")
    return dict(row)


@router.api_route("/media/{media_id}", methods=["GET", "HEAD"], include_in_schema=False)
def serve_media(media_id: str, expires: int, signature: str, service: Octopus):
    store = service.store
    if len(signature) != 64 or expires <= time.time() or not secrets.compare_digest(
        signature.encode(), store.settings.digest("media", f"{media_id}.{expires}").encode(),
    ):
        raise HTTPException(404, "Archivo inexistente.")
    with store.connect() as conn:
        row = conn.execute("SELECT id, content_type FROM media WHERE id=?", (media_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Archivo inexistente.")
    path = store.media_path(row["id"])
    if not path.is_file():
        raise HTTPException(404, "Archivo inexistente.")
    return FileResponse(path, media_type=row["content_type"], headers={
        "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    })
