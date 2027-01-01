"""
Centralized append-only audit logging service for ClaimSync.

Security guarantees:
- Writes to PostgreSQL `audit_logs` inside the caller's transaction so security-critical
  operations never commit without their corresponding audit entry.
- Automatically strips sensitive secret/credential/token keys from metadata.
- Never stores passwords, Firebase ID tokens, API keys, or service-account JSON.
"""

from __future__ import annotations

from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from models import AuditLog, User, utc_now
from utils.pii import mask_aadhaar_numbers

FORBIDDEN_METADATA_KEYS = {
    "password",
    "initial_password",
    "password_hash",
    "token",
    "id_token",
    "access_token",
    "refresh_token",
    "authorization",
    "secret",
    "api_key",
    "private_key",
    "credentials",
}


def sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any] | None:
    """Recursively drop secret-like keys and mask Aadhaar-like strings in audit metadata."""
    if metadata is None:
        return None
    cleaned: dict[str, Any] = {}
    for key, value in metadata.items():
        if str(key).strip().lower() in FORBIDDEN_METADATA_KEYS:
            continue
        if isinstance(value, dict):
            cleaned[key] = sanitize_metadata(value)
        elif isinstance(value, list):
            cleaned[key] = [
                sanitize_metadata(item)
                if isinstance(item, dict)
                else (mask_aadhaar_numbers(item) if isinstance(item, str) else item)
                for item in value
            ]
        elif isinstance(value, str):
            cleaned[key] = mask_aadhaar_numbers(value)
        else:
            cleaned[key] = value
    return cleaned


def get_client_ip(request: Request | None) -> str | None:
    """Extract client IP safely (truncated to IPv6 max length 45)."""
    if request is None:
        return None
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        ip = forwarded.split(",")[0].strip()
        if ip:
            return ip[:45]
    if request.client and request.client.host:
        return str(request.client.host)[:45]
    return None


def record_audit_event(
    db: Session,
    *,
    event_type: str,
    target_type: str,
    target_id: str | int | None = None,
    actor: User | None = None,
    actor_user_id: int | None = None,
    actor_role: str | None = None,
    metadata: dict[str, Any] | None = None,
    request: Request | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    """
    Append an AuditLog record to the current SQLAlchemy session (no auto-commit).

    Callers should commit the business mutation and this audit row in one atomic
    transaction so audit logging failures roll back security-critical actions.
    """
    resolved_user_id = actor_user_id if actor_user_id is not None else (actor.id if actor else None)
    resolved_role = actor_role if actor_role is not None else (actor.role_code if actor else None)
    resolved_ip = ip_address if ip_address is not None else get_client_ip(request)

    entry = AuditLog(
        actor_user_id=resolved_user_id,
        actor_role=(resolved_role or None),
        event_type=event_type.strip().upper()[:100],
        target_type=target_type.strip().lower()[:60],
        target_id=str(target_id)[:128] if target_id is not None else None,
        event_metadata=sanitize_metadata(metadata),
        ip_address=resolved_ip[:45] if resolved_ip else None,
        created_at=utc_now(),
    )
    db.add(entry)
    return entry
