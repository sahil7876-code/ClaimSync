"""
Secure file upload validation and storage utilities for ClaimSync.

Supports: PDF, JPG, JPEG, PNG.
Security measures:
- Extension allowlist + MIME type check + file magic-byte signature verification
- Size limit enforcement (MAX_UPLOAD_SIZE_MB from Backend/.env, default 10 MB)
- UUID-generated stored filenames so duplicates never overwrite existing files
- Resolved path traversal check keeping all files inside UPLOAD_DIR
- SHA-256 digest calculation for exact duplicate detection
"""

from __future__ import annotations

import hashlib
import logging
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import HTTPException, UploadFile, status
from sqlalchemy.orm import Session

logger = logging.getLogger("claimsync.file_handler")
MIN_UPLOAD_SIZE_MB = 1
MAX_ALLOWED_UPLOAD_SIZE_MB = 50
DEFAULT_UPLOAD_SIZE_MB = 10

BACKEND_DIR = Path(__file__).resolve().parent.parent

ALLOWED_EXTENSIONS = {"pdf", "jpg", "jpeg", "png"}
ALLOWED_MIME_BY_EXT = {
    "pdf": {"application/pdf"},
    "jpg": {"image/jpeg", "image/jpg"},
    "jpeg": {"image/jpeg", "image/jpg"},
    "png": {"image/png"},
}


@dataclass(frozen=True)
class SavedFileInfo:
    original_filename: str
    stored_filename: str
    file_path: str
    file_extension: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str


def get_upload_dir() -> Path:
    raw = os.getenv("UPLOAD_DIR", "uploads/documents").strip() or "uploads/documents"
    path = Path(raw)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    path.mkdir(parents=True, exist_ok=True)
    return path.resolve()


def get_processed_dir() -> Path:
    raw = os.getenv("PROCESSED_DIR", "uploads/processed").strip() or "uploads/processed"
    path = Path(raw)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    path.mkdir(parents=True, exist_ok=True)
    return path.resolve()


def _env_default_upload_mb() -> int:
    try:
        mb = int(os.getenv("MAX_UPLOAD_SIZE_MB", str(DEFAULT_UPLOAD_SIZE_MB)).strip() or str(DEFAULT_UPLOAD_SIZE_MB))
    except ValueError:
        mb = DEFAULT_UPLOAD_SIZE_MB
    return max(MIN_UPLOAD_SIZE_MB, min(MAX_ALLOWED_UPLOAD_SIZE_MB, mb))


def _parse_upload_mb_setting(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        mb = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        mb = int(raw.strip())
    else:
        return None
    if not (MIN_UPLOAD_SIZE_MB <= mb <= MAX_ALLOWED_UPLOAD_SIZE_MB):
        return None
    return mb


def get_max_upload_bytes(db: Session | None = None) -> int:
    """
    Resolve effective max upload size in bytes.

    Reads `SystemSetting(key='max_upload_size_mb')` when `db` is supplied.
    Rejects booleans, non-integers, or out-of-range values (<1 or >50 MB) and
    falls back safely to MAX_UPLOAD_SIZE_MB env (default 10 MB) on missing/error.
    """
    mb = _env_default_upload_mb()
    if db is not None:
        try:
            from models import SystemSetting

            setting = (
                db.query(SystemSetting)
                .filter(SystemSetting.key == "max_upload_size_mb")
                .first()
            )
            if setting is not None:
                parsed = _parse_upload_mb_setting(setting.value)
                if parsed is not None:
                    mb = parsed
                else:
                    logger.warning(
                        "Ignoring invalid max_upload_size_mb setting (%r); using default %d MB.",
                        setting.value,
                        mb,
                    )
        except Exception as exc:
            logger.warning(
                "Could not read max_upload_size_mb setting (%s); using default %d MB.",
                type(exc).__name__,
                mb,
            )
    return mb * 1024 * 1024


def validate_magic_bytes(extension: str, content: bytes) -> bool:
    """Confirm the file's leading magic bytes actually match its claimed extension."""
    if extension == "pdf":
        return content.startswith(b"%PDF-")
    if extension in ("jpg", "jpeg"):
        return content.startswith(b"\xff\xd8\xff")
    if extension == "png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    return False


def compute_sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def save_validated_upload(upload: UploadFile, *, db: Session | None = None) -> SavedFileInfo:
    """Validate and safely store an uploaded PDF/JPG/JPEG/PNG file."""
    original_name = Path(upload.filename or "").name.strip()
    if not original_name or "." not in original_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must have a valid filename and extension (pdf, jpg, jpeg, png).",
        )

    extension = original_name.rsplit(".", 1)[-1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file type '.{extension}'. Allowed: PDF, JPG, JPEG, PNG.",
        )

    mime_type = (upload.content_type or "").lower().split(";")[0].strip()
    if mime_type and mime_type not in ALLOWED_MIME_BY_EXT[extension]:
        # Allow octet-stream only if magic bytes match below
        if mime_type != "application/octet-stream":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"MIME type '{mime_type}' does not match extension '.{extension}'.",
            )

    max_bytes = get_max_upload_bytes(db=db)
    content = upload.file.read(max_bytes + 1)
    if not content:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    if len(content) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.",
        )

    if not validate_magic_bytes(extension, content):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File content signature does not match '.{extension}' format.",
        )

    sha256_hash = compute_sha256(content)
    stored_filename = f"{uuid.uuid4().hex}.{extension}"

    upload_dir = get_upload_dir()
    dest = (upload_dir / stored_filename).resolve()
    # Defense-in-depth path traversal guard
    if upload_dir not in dest.parents:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid upload path.",
        )

    dest.write_bytes(content)

    # Store path relative to Backend/ when inside Backend/ for portability
    try:
        stored_path = str(dest.relative_to(BACKEND_DIR))
    except ValueError:
        stored_path = str(dest)

    normalized_mime = mime_type or next(iter(ALLOWED_MIME_BY_EXT[extension]))
    return SavedFileInfo(
        original_filename=original_name[:255],
        stored_filename=stored_filename,
        file_path=stored_path.replace("\\", "/"),
        file_extension=extension,
        mime_type=normalized_mime,
        file_size_bytes=len(content),
        sha256_hash=sha256_hash,
    )


def resolve_stored_file_path(file_path: str) -> Path:
    """Resolve a stored relative or absolute document path."""
    path = Path(file_path)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    return path.resolve()
