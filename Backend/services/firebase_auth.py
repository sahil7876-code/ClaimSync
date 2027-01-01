"""
Firebase Admin SDK token verification, 5-role RBAC, hierarchy, and ownership helpers.

Canonical five roles (stored in the `roles` lookup table):
- SUPER_ADMIN    : System-level administration, ADMIN account management, system settings, final decisions
- ADMIN          : Operational administration, employee/claimant management, master data, claim assignment, final decisions
- CLAIMS_OFFICER : Assigned claim review, document requests, recommendation submission (NO final decisions)
- VERIFIER       : Assigned verification task inspection & verification submission (NO final decisions)
- CLAIMANT       : Policyholder or eligible nominee self-service claim tracking

Security rules:
- Never create fake Firebase credentials or bypass token verification.
- Never auto-promote the first registered user to ADMIN or SUPER_ADMIN.
- Public registration always assigns CLAIMANT.
- Default-deny authorization: unknown or missing roles always receive HTTP 403.
- Final decisions (APPROVED, REJECTED, SETTLED) require SUPER_ADMIN or ADMIN only.
- CLAIMS_OFFICER and VERIFIER are strictly scoped to their assigned claims.
- ADMIN cannot create, promote, demote, deactivate, or modify SUPER_ADMIN or peer ADMIN accounts.
- No HTTP endpoint may ever create or promote an account to SUPER_ADMIN (CLI bootstrap only).
- If Firebase credentials are missing, protected endpoints fail closed with HTTP 503.
"""

from __future__ import annotations

import base64
import json
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import firebase_admin
from dotenv import load_dotenv
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from firebase_admin import auth as fb_auth
from firebase_admin import credentials
from sqlalchemy.orm import Session, joinedload

from database import get_db
from models import Claim, Nominee, Policy, Policyholder, Role, User, utc_now
from services.audit import record_audit_event

logger = logging.getLogger("claimsync.firebase_auth")
FIREBASE_ROLE_CLAIM_KEY = "claimsync_role"
FIREBASE_ROLE_SYNC_AUDIT_EVENT = "SUPER_ADMIN_SYNCED_FROM_FIREBASE_CLAIM"

BACKEND_DIR = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=BACKEND_DIR / ".env")

ROLE_SUPER_ADMIN = "SUPER_ADMIN"
ROLE_ADMIN = "ADMIN"
ROLE_CLAIMS_OFFICER = "CLAIMS_OFFICER"
ROLE_VERIFIER = "VERIFIER"
ROLE_CLAIMANT = "CLAIMANT"

VALID_ROLES = (
    ROLE_SUPER_ADMIN,
    ROLE_ADMIN,
    ROLE_CLAIMS_OFFICER,
    ROLE_VERIFIER,
    ROLE_CLAIMANT,
)
ADMIN_ROLES = (ROLE_SUPER_ADMIN, ROLE_ADMIN)
STAFF_ROLES = (ROLE_SUPER_ADMIN, ROLE_ADMIN, ROLE_CLAIMS_OFFICER, ROLE_VERIFIER)
EMPLOYEE_ROLES = (ROLE_CLAIMS_OFFICER, ROLE_VERIFIER)
# Only SUPER_ADMIN and ADMIN may make final claim decisions (APPROVED, REJECTED, SETTLED).
DECISION_ROLES = (ROLE_SUPER_ADMIN, ROLE_ADMIN)
ASSIGNMENT_ROLES = (ROLE_SUPER_ADMIN, ROLE_ADMIN)
MASTER_DATA_WRITE_ROLES = (ROLE_SUPER_ADMIN, ROLE_ADMIN)
VERIFICATION_ROLES = (ROLE_SUPER_ADMIN, ROLE_ADMIN, ROLE_CLAIMS_OFFICER, ROLE_VERIFIER)
CLAIM_CREATE_ROLES = (ROLE_SUPER_ADMIN, ROLE_ADMIN, ROLE_CLAIMANT)

# Roles that an ADMIN is permitted to create/assign/manage (never SUPER_ADMIN or ADMIN).
ADMIN_MANAGEABLE_ROLES = (ROLE_CLAIMS_OFFICER, ROLE_VERIFIER, ROLE_CLAIMANT)
# Roles that a SUPER_ADMIN is permitted to create/assign via HTTP API (SUPER_ADMIN is CLI-only).
SUPER_ADMIN_API_MANAGEABLE_ROLES = (
    ROLE_ADMIN,
    ROLE_CLAIMS_OFFICER,
    ROLE_VERIFIER,
    ROLE_CLAIMANT,
)

# Reads "Authorization: Bearer <token>" without raising an opaque default error.
bearer_scheme = HTTPBearer(auto_error=False)


class FirebaseNotConfiguredError(RuntimeError):
    """Raised when Firebase Admin SDK credentials are missing or invalid."""


def _resolve_credentials_path() -> Path | None:
    """Resolve FIREBASE_CREDENTIALS_PATH from Backend/.env relative to Backend/."""
    raw_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "").strip()
    if not raw_path:
        return None
    path = Path(raw_path)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    return path


def _load_credentials_json_from_env() -> dict[str, Any] | None:
    """
    Optionally load Firebase Admin service-account credentials from
    FIREBASE_CREDENTIALS_JSON (raw JSON string or base64-encoded JSON) for
    cloud container deployments where mounting a local JSON file is unsafe.
    """
    raw = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
    if not raw:
        return None
    if not raw.startswith("{"):
        try:
            raw = base64.b64decode(raw).decode("utf-8")
        except Exception as exc:
            raise FirebaseNotConfiguredError(
                "FIREBASE_CREDENTIALS_JSON is not valid JSON or base64-encoded JSON."
            ) from exc
    try:
        parsed = json.loads(raw)
    except Exception as exc:
        raise FirebaseNotConfiguredError(
            "FIREBASE_CREDENTIALS_JSON could not be parsed as valid JSON."
        ) from exc
    if not isinstance(parsed, dict) or not parsed.get("private_key") or not parsed.get("client_email"):
        raise FirebaseNotConfiguredError(
            "FIREBASE_CREDENTIALS_JSON is missing required service-account fields."
        )
    return parsed


def is_firebase_configured() -> bool:
    """Return True if Firebase Admin credentials are configured via file path or env JSON."""
    cred_path = _resolve_credentials_path()
    if cred_path is not None and cred_path.is_file():
        return True
    try:
        return _load_credentials_json_from_env() is not None
    except FirebaseNotConfiguredError:
        return False


def initialize_firebase() -> firebase_admin.App:
    """
    Lazily initialize Firebase Admin SDK using either:
    1. FIREBASE_CREDENTIALS_PATH (local service-account JSON file), or
    2. FIREBASE_CREDENTIALS_JSON (raw or base64 JSON env var for cloud deployments).

    Never falls back to fake credentials or disables verification.
    """
    if firebase_admin._apps:
        return firebase_admin.get_app()

    project_id = os.getenv("FIREBASE_PROJECT_ID", "").strip() or None
    options = {"projectId": project_id} if project_id else None

    cred_path = _resolve_credentials_path()
    if cred_path is not None:
        if not cred_path.is_file():
            raise FirebaseNotConfiguredError(
                "The file specified by FIREBASE_CREDENTIALS_PATH was not found. "
                "Verify the path in Backend/.env."
            )
        cred = credentials.Certificate(str(cred_path))
        return firebase_admin.initialize_app(cred, options=options)

    cred_dict = _load_credentials_json_from_env()
    if cred_dict is not None:
        cred = credentials.Certificate(cred_dict)
        return firebase_admin.initialize_app(cred, options=options)

    raise FirebaseNotConfiguredError(
        "FIREBASE_CREDENTIALS_PATH (or FIREBASE_CREDENTIALS_JSON for cloud deployments) "
        "is not set. Configure Firebase Admin credentials before calling protected endpoints."
    )


def verify_firebase_token(id_token: str) -> dict[str, Any]:
    """Verify a Firebase ID token (including revocation check) and return decoded claims."""
    initialize_firebase()
    return fb_auth.verify_id_token(id_token, check_revoked=True)


def create_firebase_user(
    *,
    email: str,
    display_name: str | None = None,
    password: str | None = None,
    phone_number: str | None = None,
) -> Any:
    """
    Create a Firebase Authentication user via Firebase Admin SDK.

    Never stores passwords in PostgreSQL and never exposes credentials.
    Raises FirebaseNotConfiguredError if Firebase Admin SDK is unconfigured.
    """
    initialize_firebase()
    kwargs: dict[str, Any] = {
        "email": email,
        "email_verified": False,
        "disabled": False,
    }
    if display_name:
        kwargs["display_name"] = display_name
    if password:
        kwargs["password"] = password
    if phone_number:
        kwargs["phone_number"] = phone_number
    return fb_auth.create_user(**kwargs)


def delete_firebase_user(uid: str) -> None:
    """Delete a Firebase Auth user (used only for rollback on partial creation failure)."""
    initialize_firebase()
    fb_auth.delete_user(uid)


def set_firebase_user_disabled(uid: str, *, disabled: bool) -> None:
    """Enable/disable a Firebase Auth user and revoke refresh tokens when disabling."""
    initialize_firebase()
    fb_auth.update_user(uid, disabled=disabled)
    if disabled:
        fb_auth.revoke_refresh_tokens(uid)


def get_firebase_claims(
    http_credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    """Extract and verify the Bearer Firebase ID token from Authorization header."""
    if http_credentials is None or http_credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header. Expected: Bearer <Firebase ID token>.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = http_credentials.credentials.strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        decoded = verify_firebase_token(token)
    except FirebaseNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except fb_auth.ExpiredIdTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Firebase ID token has expired. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except fb_auth.RevokedIdTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Firebase ID token has been revoked. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except (fb_auth.InvalidIdTokenError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Firebase ID token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not verify Firebase ID token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if not decoded.get("uid"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Verified token is missing the required 'uid' claim.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return decoded


def get_role_by_code(db: Session, role_code: str) -> Role | None:
    """Fetch a Role record by its canonical uppercase role_code."""
    return db.query(Role).filter(Role.role_code == role_code).first()


def is_firebase_role_sync_enabled() -> bool:
    """Return True only when ENABLE_FIREBASE_ROLE_SYNC is explicitly set to 'true'."""
    return os.getenv("ENABLE_FIREBASE_ROLE_SYNC", "false").strip().lower() == "true"


def _get_role_sync_allowed_emails() -> set[str]:
    """Optional comma-separated email allowlist (empty set = no extra email filter)."""
    raw = os.getenv("FIREBASE_ROLE_SYNC_ALLOWED_EMAILS", "").strip()
    if not raw:
        return set()
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def sync_super_admin_from_firebase_claim(
    db: Session,
    user: User,
    claims: dict[str, Any],
) -> bool:
    """
    Opt-in, one-way, audited synchronization of verified Firebase Custom Claim
    `claimsync_role == "SUPER_ADMIN"` into PostgreSQL `users.role_id`.

    Security guarantees:
    - Disabled by default (requires ENABLE_FIREBASE_ROLE_SYNC=true).
    - Trusts ONLY the cryptographically verified Firebase ID token `claims` dict.
    - Accepts ONLY the exact key/value `claimsync_role: "SUPER_ADMIN"`.
    - Promotes ONLY an existing, active PostgreSQL user whose firebase_uid and
      verified token email match the database record (and optional allowlist).
    - Never demotes existing SUPER_ADMIN accounts when the claim is absent.
    - Updates role and records SUPER_ADMIN_SYNCED_FROM_FIREBASE_CLAIM atomically,
      rolling back cleanly on any failure.
    """
    if not is_firebase_role_sync_enabled():
        return False

    raw_role_claim = claims.get(FIREBASE_ROLE_CLAIM_KEY)
    if not isinstance(raw_role_claim, str) or raw_role_claim != ROLE_SUPER_ADMIN:
        return False

    if not user.is_active:
        return False

    claim_uid = str(claims.get("uid") or "").strip()
    db_uid = str(user.firebase_uid or "").strip() if isinstance(user.firebase_uid, str) else ""
    if not claim_uid or not db_uid or claim_uid != db_uid:
        return False

    # Never duplicate audit entries or disturb already-SUPER_ADMIN accounts.
    if user.role_code == ROLE_SUPER_ADMIN:
        return False

    if claims.get("email_verified") is not True:
        logger.warning(
            "firebase_role_sync_skipped reason=email_not_verified user_id=%s",
            user.id,
        )
        return False

    raw_token_email = claims.get("email")
    token_email = raw_token_email.strip().lower() if isinstance(raw_token_email, str) else ""
    db_email = str(user.email or "").strip().lower()
    if not token_email or not db_email or token_email != db_email:
        logger.warning(
            "firebase_role_sync_skipped reason=email_mismatch user_id=%s",
            user.id,
        )
        return False

    allowlist = _get_role_sync_allowed_emails()
    if allowlist and token_email not in allowlist:
        logger.warning(
            "firebase_role_sync_skipped reason=email_not_allowlisted user_id=%s",
            user.id,
        )
        return False

    super_admin_role = (
        db.query(Role)
        .filter(Role.role_code == ROLE_SUPER_ADMIN)
        .with_for_update()
        .first()
    )
    if super_admin_role is None:
        logger.warning(
            "firebase_role_sync_skipped reason=missing_super_admin_role user_id=%s",
            user.id,
        )
        return False

    if user.role_id == super_admin_role.id:
        db.rollback()
        return False

    previous_role_id = user.role_id
    previous_role = user.role
    previous_role_code = user.role_code or None
    previous_updated_at = user.updated_at
    now = utc_now()

    user.role_id = super_admin_role.id
    user.role = super_admin_role
    user.updated_at = now
    try:
        record_audit_event(
            db,
            event_type=FIREBASE_ROLE_SYNC_AUDIT_EVENT,
            target_type="user",
            target_id=user.id,
            actor_user_id=None,
            actor_role="FIREBASE_CUSTOM_CLAIM",
            metadata={
                "target_email": user.email,
                "previous_role_code": previous_role_code,
                "new_role_code": ROLE_SUPER_ADMIN,
                "claim_key": FIREBASE_ROLE_CLAIM_KEY,
            },
        )
        db.commit()
    except Exception as exc:
        user.role_id = previous_role_id
        user.role = previous_role
        user.updated_at = previous_updated_at
        db.rollback()
        logger.error(
            "firebase_role_sync_failed user_id=%s error=%s",
            user.id,
            type(exc).__name__,
        )
        return False

    db.refresh(user)
    logger.info(
        "firebase_role_sync_promoted user_id=%s previous_role=%s new_role=%s",
        user.id,
        previous_role_code,
        ROLE_SUPER_ADMIN,
    )
    return True


def get_current_user(
    claims: dict[str, Any] = Depends(get_firebase_claims),
    db: Session = Depends(get_db),
) -> User:
    """Return the authenticated, active User from PostgreSQL with Role eagerly loaded."""
    firebase_uid = str(claims["uid"])
    user = (
        db.query(User)
        .options(joinedload(User.role))
        .filter(User.firebase_uid == firebase_uid)
        .first()
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User profile is not synced with the backend yet. Call POST /api/auth/register first.",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This user account is inactive. Contact an administrator.",
        )
    sync_super_admin_from_firebase_claim(db, user, claims)
    # Default-deny if DB role is missing or unrecognized.
    if user.role_code not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account role is invalid or unassigned. Access denied.",
        )
    return user


def require_roles(*allowed_roles: str) -> Callable[..., User]:
    """Build a FastAPI dependency restricting an endpoint to specific canonical role codes."""
    invalid = [role for role in allowed_roles if role not in VALID_ROLES]
    if invalid:
        raise ValueError(f"Unsupported role(s) in require_roles: {invalid}")

    def _check_role(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role_code not in VALID_ROLES or current_user.role_code not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied. Role '{current_user.role_code}' is not permitted "
                    f"for this action. Required: {', '.join(allowed_roles)}."
                ),
            )
        return current_user

    return _check_role


# Reusable RBAC dependencies
require_super_admin = require_roles(ROLE_SUPER_ADMIN)
require_admin_or_super_admin = require_roles(*ADMIN_ROLES)
# Kept for compatibility across existing callers; hierarchy checks distinguish ADMIN vs SUPER_ADMIN.
require_admin = require_admin_or_super_admin
require_master_data_writer = require_roles(*MASTER_DATA_WRITE_ROLES)
require_claim_creator = require_roles(*CLAIM_CREATE_ROLES)
require_claims_officer = require_roles(ROLE_CLAIMS_OFFICER)
require_verifier = require_roles(ROLE_VERIFIER)
require_claimant = require_roles(ROLE_CLAIMANT)
require_staff = require_roles(*STAFF_ROLES)
require_assignment_role = require_roles(*ASSIGNMENT_ROLES)
require_verification_role = require_roles(*VERIFICATION_ROLES)
require_decision_role = require_roles(*DECISION_ROLES)
require_any_user = require_roles(*VALID_ROLES)


# ---------------------------------------------------------------------------
# Administrative role-hierarchy enforcement (server-side only)
# ---------------------------------------------------------------------------
def get_manageable_role_codes(actor: User) -> tuple[str, ...]:
    """Return role codes the actor may create or assign via HTTP APIs."""
    if actor.role_code == ROLE_SUPER_ADMIN:
        return SUPER_ADMIN_API_MANAGEABLE_ROLES
    if actor.role_code == ROLE_ADMIN:
        return ADMIN_MANAGEABLE_ROLES
    return ()


def assert_can_manage_user(
    actor: User,
    *,
    target_role_code: str | None = None,
    existing_target: User | None = None,
    action: str = "manage",
) -> None:
    """
    Enforce the approved five-role administrative hierarchy on every user-management API.

    Rules:
    - Only SUPER_ADMIN and ADMIN may manage users.
    - No HTTP API may create, promote to, demote, or deactivate SUPER_ADMIN accounts.
    - ADMIN may ONLY manage CLAIMS_OFFICER, VERIFIER, and CLAIMANT.
      ADMIN cannot touch SUPER_ADMIN or peer ADMIN accounts.
    - SUPER_ADMIN may create/view/update/activate/deactivate ADMIN and operational accounts.
    """
    if actor.role_code not in ADMIN_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied. Administrative privileges are required.",
        )

    manageable = get_manageable_role_codes(actor)

    if existing_target is not None:
        existing_role = existing_target.role_code
        if existing_role == ROLE_SUPER_ADMIN and action in ("create", "update_role", "update_status"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="SUPER_ADMIN accounts cannot be modified or deactivated through this API.",
            )
        if existing_role not in manageable and existing_target.id != actor.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied. Role '{actor.role_code}' cannot {action} "
                    f"an account with role '{existing_role}'."
                ),
            )

    if target_role_code is not None:
        normalized = target_role_code.strip().upper()
        if normalized == ROLE_SUPER_ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "SUPER_ADMIN privileges cannot be granted through HTTP APIs. "
                    "Use the authorized CLI bootstrap procedure."
                ),
            )
        if normalized not in manageable:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied. Role '{actor.role_code}' cannot assign "
                    f"role '{normalized}'."
                ),
            )


# ---------------------------------------------------------------------------
# Policyholder, Nominee & Assignment ownership checks (enforced server-side)
# ---------------------------------------------------------------------------
def resolve_claim_submission_ownership(
    db: Session,
    current_user: User,
    policy_id: int,
    requested_nominee_id: int | None = None,
) -> tuple[Policy, int, int | None]:
    """
    Authorize claim creation/submission and resolve consistent (policy, policyholder_id, nominee_id).

    Rules:
    - Policy must exist.
    - For SUPER_ADMIN / ADMIN:
        Policy exists and any requested_nominee_id must belong to this policy.
    - For CLAIMS_OFFICER / VERIFIER:
        Not permitted to create claims directly (HTTP 403).
    - For CLAIMANT users:
        1. If the linked policyholder has policyholders.user_id == current_user.id, allow.
           If requested_nominee_id is provided, confirm it belongs to this policy.
        2. Otherwise, check nominees where nominees.policy_id == policy_id AND
           nominees.user_id == current_user.id. If found, bind claims.nominee_id to THAT
           nominee's record (rejecting any mismatched requested_nominee_id).
        3. Otherwise raise HTTP 403.
    """
    if current_user.role_code not in CLAIM_CREATE_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{current_user.role_code}' is not permitted to create claims.",
        )

    policy = db.query(Policy).filter(Policy.id == policy_id).first()
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found.",
        )

    if current_user.role_code in ADMIN_ROLES:
        if requested_nominee_id is not None:
            nominee = (
                db.query(Nominee)
                .filter(Nominee.id == requested_nominee_id, Nominee.policy_id == policy.id)
                .first()
            )
            if nominee is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Selected nominee does not belong to this policy.",
                )
            return policy, policy.policyholder_id, nominee.id
        return policy, policy.policyholder_id, None

    # CLAIMANT path 1: authenticated user is the linked policyholder
    policyholder = (
        db.query(Policyholder).filter(Policyholder.id == policy.policyholder_id).first()
    )
    if policyholder is not None and policyholder.user_id == current_user.id:
        if requested_nominee_id is not None:
            nominee = (
                db.query(Nominee)
                .filter(Nominee.id == requested_nominee_id, Nominee.policy_id == policy.id)
                .first()
            )
            if nominee is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Selected nominee does not belong to this policy.",
                )
            return policy, policyholder.id, nominee.id
        return policy, policyholder.id, None

    # CLAIMANT path 2: authenticated user is an eligible nominee on this policy
    eligible_nominees = (
        db.query(Nominee)
        .filter(Nominee.policy_id == policy.id, Nominee.user_id == current_user.id)
        .all()
    )
    if eligible_nominees:
        if len(eligible_nominees) == 1:
            only_nominee = eligible_nominees[0]
            if requested_nominee_id is not None and requested_nominee_id != only_nominee.id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Nominee claimants may only submit claims bound to their own nominee record.",
                )
            return policy, policy.policyholder_id, only_nominee.id

        # Multiple nominee records belong to this claimant on the same policy:
        # never guess the first row — require explicit selection.
        if requested_nominee_id is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Multiple nominee records are linked to your account for this policy. "
                    "Please select the specific nominee record."
                ),
            )
        matched = next((n for n in eligible_nominees if n.id == requested_nominee_id), None)
        if matched is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Nominee claimants may only submit claims bound to their own nominee record.",
            )
        return policy, policy.policyholder_id, matched.id

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            "Access denied. You must be the policy's linked policyholder or an "
            "eligible nominee on this policy to submit a claim."
        ),
    )


def ensure_claim_access(
    db: Session,
    current_user: User,
    claim: Claim,
) -> None:
    """
    Ensure the authenticated user is allowed to view/interact with a claim.

    - SUPER_ADMIN and ADMIN: full access to all claims.
    - CLAIMS_OFFICER: strictly claims where assigned_officer_id == current_user.id.
    - VERIFIER: strictly claims where assigned_verifier_id == current_user.id.
    - CLAIMANT must be:
        1. the policy's linked policyholder (policyholders.user_id == current_user.id), OR
        2. the specific eligible nominee bound to claim.nominee_id, OR
        3. an eligible nominee on claim.policy_id who submitted the claim themselves
           when claim.nominee_id is NULL.
    - Default-deny for any other/unknown role.
    """
    role = current_user.role_code
    if role in ADMIN_ROLES:
        return

    if role == ROLE_CLAIMS_OFFICER:
        if claim.assigned_officer_id == current_user.id:
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied. This claim is not assigned to you.",
        )

    if role == ROLE_VERIFIER:
        if claim.assigned_verifier_id == current_user.id:
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied. This verification task is not assigned to you.",
        )

    if role == ROLE_CLAIMANT:
        policyholder = (
            db.query(Policyholder).filter(Policyholder.id == claim.policyholder_id).first()
        )
        if policyholder is not None and policyholder.user_id == current_user.id:
            return

        eligible_nominees = (
            db.query(Nominee)
            .filter(Nominee.policy_id == claim.policy_id, Nominee.user_id == current_user.id)
            .all()
        )
        if eligible_nominees:
            eligible_ids = {n.id for n in eligible_nominees}
            if claim.nominee_id in eligible_ids:
                return
            if claim.nominee_id is None and claim.claimant_user_id == current_user.id:
                return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Access denied. You are not authorized to access this claim.",
    )
