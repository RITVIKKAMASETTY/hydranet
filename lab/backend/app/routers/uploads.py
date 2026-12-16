import os
import subprocess
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_session
from app.models import Upload, User
from app.schemas import UploadOut
from app.security import current_user

router = APIRouter(prefix="/api/uploads", tags=["uploads"])

ALLOWED_TYPES = {"image/png", "image/jpeg", "image/gif", "application/pdf", "text/plain"}
_CHUNK = 64 * 1024


def detect_mime_type(path: Path) -> str:
    """Identify file content with the `file` utility.

    Backends commonly shell out to helpers like this (file, ffmpeg,
    ImageMagick). It is a legitimate child process of the API server and a
    deliberate hard negative for the detector.
    """
    result = subprocess.run(
        ["file", "--brief", "--mime-type", str(path)],
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    return result.stdout.strip()


@router.post("", response_model=UploadOut, status_code=status.HTTP_201_CREATED)
def create_upload(
    file: UploadFile,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
) -> Upload:
    settings = get_settings()
    upload_dir = Path(settings.upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)

    upload_id = uuid.uuid4().hex
    target = upload_dir / upload_id
    size = 0

    try:
        with target.open("wb") as out:
            while chunk := file.file.read(_CHUNK):
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise HTTPException(
                        status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "file too large"
                    )
                out.write(chunk)

        mime_type = detect_mime_type(target)
        if mime_type not in ALLOWED_TYPES:
            raise HTTPException(
                status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, f"unsupported type {mime_type}"
            )
    except BaseException:
        target.unlink(missing_ok=True)
        raise

    upload = Upload(
        id=upload_id,
        owner_id=user.id,
        original_name=os.path.basename(file.filename or "upload")[:255],
        mime_type=mime_type,
        size_bytes=size,
    )
    session.add(upload)
    session.commit()
    return upload


@router.get("/{upload_id}")
def get_upload(
    upload_id: str,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
) -> FileResponse:
    upload = session.get(Upload, upload_id)
    if upload is None or upload.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "upload not found")

    path = Path(get_settings().upload_dir) / upload.id
    if not path.is_file():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "upload not found")
    return FileResponse(path, media_type=upload.mime_type, filename=upload.original_name)
