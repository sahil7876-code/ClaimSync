"""
Authentication & user sync routes matching the existing React frontend:
- POST /api/auth/register  (called by Login.jsx on signup and Google sign-in)
- GET  /api/auth/me        (called by AuthContext.jsx on auth state change)

Security rules:
- Public registration ALWAYS assigns the CLAIMANT role (never ADMIN, even for the first user).
- Idempotent re-sync never alters an existing user's role_id.
- Staff role assignment is restricted to administrators / CLI bootstrap.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session, joinedload

from database import get_db
from models import SystemSetting, User, utc_now
from schemas import AuthRegisterRequest, UserAuthResponse
from services.audit import record_audit_event
from services.firebase_auth import (
    ROLE_CLAIMANT,
    get_current_user,
    get_firebase_claims,
    get_role_by_code,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
logger = logging.getLogger("claimsync.auth")


def _is_public_registration_allowed(db: Session) -> bool:
    """
    Read `allow_public_registration` from SystemSetting.

    - Missing row: safe default True (preserves default onboarding behavior).
    - Boolean row: returns the configured boolean value.
    - Non-boolean value or DB read failure: fails safely with HTTP 503.
    """
    try:
        setting = (
            db.query(SystemSetting)
            .filter(SystemSetting.key == "allow_public_registration")
            .first()
        )
    except Exception as exc:
        logger.warning("Failed to read allow_public_registration setting: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Registration settings could not be verified. Please try again later.",
        ) from exc

    if setting is None:
        return True
    if not isinstance(setting.value, bool):
        logger.warning(
            "Invalid type for allow_public_registration setting: %s",
            type(setting.value).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Registration settings are misconfigured. Contact an administrator.",
        )
    return setting.value


def _build_full_name(first_name: str, last_name: str, fallback: str) -> str:
    combined = " ".join(part for part in (first_name.strip(), last_name.strip()) if part)
    return combined or fallback


@router.post(
    "/register",
    response_model=UserAuthResponse,
    summary="Register or sync a Firebase-authenticated user in PostgreSQL",
)
def register_or_sync_user(
    payload: AuthRegisterRequest,
    response: Response,
    request: Request,
    claims: dict[str, Any] = Depends(get_firebase_claims),
    db: Session = Depends(get_db),
) -> User:
    """
    Sync the signed-in Firebase user with the 'users' table.

    - First call for a firebase_uid: creates a new user assigned the CLAIMANT role (HTTP 201).
      Never promotes the first user to ADMIN and ignores any client-supplied role fields.
    - Subsequent calls: updates missing profile info and last_login_at (HTTP 200)
      without changing the user's assigned role_id.
    """
    firebase_uid = str(claims["uid"])
    token_email = str(claims.get("email") or "").strip().lower()
    request_email = (payload.email or "").strip().lower()
    email = token_email or request_email

    if not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email address is required to register a user profile.",
        )

    existing_user = (
        db.query(User)
        .options(joinedload(User.role))
        .filter(User.firebase_uid == firebase_uid)
        .first()
    )
    if existing_user is not None:
        if not existing_user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This user account is inactive. Contact an administrator.",
            )
        if payload.first_name and not existing_user.first_name:
            existing_user.first_name = payload.first_name
        if payload.last_name and not existing_user.last_name:
            existing_user.last_name = payload.last_name
        if payload.phone and not existing_user.phone:
            existing_user.phone = payload.phone
        existing_user.full_name = _build_full_name(
            existing_user.first_name,
            existing_user.last_name,
            existing_user.full_name or str(claims.get("name") or email),
        )
        existing_user.last_login_at = utc_now()
        db.commit()
        db.refresh(existing_user)
        response.status_code = status.HTTP_200_OK
        return existing_user

    # Enforce persistent `allow_public_registration` setting strictly for NEW accounts.
    if not _is_public_registration_allowed(db):
        try:
            record_audit_event(
                db,
                event_type="REGISTRATION_BLOCKED",
                target_type="user",
                target_id=None,
                actor_user_id=None,
                actor_role=None,
                metadata={"email": email, "reason": "public_registration_disabled"},
                request=request,
            )
            db.commit()
        except Exception:
            db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration is currently disabled by the system administrator.",
        )

    # Guard against two different Firebase accounts claiming the same email.
    email_owner = db.query(User).filter(User.email == email).first()
    if email_owner is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email is already registered under a different Firebase user.",
        )

    claimant_role = get_role_by_code(db, ROLE_CLAIMANT)
    if claimant_role is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "System roles are not seeded yet (missing 'CLAIMANT' role). "
                "Run Backend/scripts/seed_lookups.py after creating database tables."
            ),
        )

    first_name = payload.first_name
    last_name = payload.last_name
    token_name = str(claims.get("name") or "").strip()
    if not first_name and not last_name and token_name:
        parts = token_name.split()
        first_name = parts[0]
        last_name = " ".join(parts[1:])

    full_name = _build_full_name(first_name, last_name, token_name or email)
    now = utc_now()

    new_user = User(
        firebase_uid=firebase_uid,
        email=email,
        first_name=first_name,
        last_name=last_name,
        full_name=full_name,
        phone=payload.phone,
        role_id=claimant_role.id,
        role=claimant_role,
        is_active=True,
        last_login_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(new_user)
    db.flush()
    record_audit_event(
        db,
        event_type="USER_REGISTERED",
        target_type="user",
        target_id=new_user.id,
        actor=new_user,
        metadata={"email": email, "role_code": ROLE_CLAIMANT},
        request=request,
    )
    db.commit()
    db.refresh(new_user)
    response.status_code = status.HTTP_201_CREATED
    return new_user


@router.get(
    "/me",
    response_model=UserAuthResponse,
    summary="Get the currently authenticated user's profile and role",
)
def get_me(current_user: User = Depends(get_current_user)) -> User:
    """Return the signed-in user's synced PostgreSQL profile (preserves role_name for React)."""
    return current_user
