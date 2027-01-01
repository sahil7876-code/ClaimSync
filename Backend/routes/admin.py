"""
Admin, SUPER_ADMIN hierarchy, staff user management, claim assignment (officer + verifier),
audit log, dashboard summary, follow-up, and persistent system_settings routes.

Security guarantees:
- User management enforces the five-role hierarchy server-side via assert_can_manage_user().
  * Only SUPER_ADMIN can create, modify, activate, or deactivate ADMIN accounts.
  * ADMIN can manage CLAIMS_OFFICER, VERIFIER, and CLAIMANT only.
  * Neither ADMIN nor SUPER_ADMIN can grant SUPER_ADMIN privileges via HTTP APIs (CLI bootstrap only).
  * Self-role modification, self-deactivation, and removing the last active ADMIN/SUPER_ADMIN are blocked.
- All security-critical mutations record append-only entries in PostgreSQL `audit_logs`
  within the same transaction.
- System settings are persisted in PostgreSQL `system_settings` with SYSTEM vs OPERATIONAL scope.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from firebase_admin import auth as fb_auth
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from database import get_db
from models import (
    AuditLog,
    Claim,
    ClaimStatusHistory,
    Document,
    OcrResult,
    Role,
    SystemSetting,
    User,
    VerificationResult,
    utc_now,
)
from schemas import (
    AdminUserCreateRequest,
    AdminUserCreateResponse,
    AdminUserRoleUpdateRequest,
    AdminUserStatusUpdateRequest,
    ClaimAssignRequest,
    FollowupCreateRequest,
    RoleResponse,
    UserAuthResponse,
)
from services.audit import record_audit_event
from services.classification import load_evaluation_report
from services.firebase_auth import (
    ADMIN_ROLES,
    ROLE_ADMIN,
    ROLE_CLAIMANT,
    ROLE_CLAIMS_OFFICER,
    ROLE_SUPER_ADMIN,
    ROLE_VERIFIER,
    STAFF_ROLES,
    FirebaseNotConfiguredError,
    assert_can_manage_user,
    create_firebase_user,
    delete_firebase_user,
    ensure_claim_access,
    get_current_user,
    get_manageable_role_codes,
    get_role_by_code,
    require_admin_or_super_admin,
    require_assignment_role,
    require_staff,
    set_firebase_user_disabled,
)
from utils.helpers import get_accessible_claim_ids, get_claim_by_identifier
from utils.pii import mask_aadhaar_numbers

router = APIRouter(tags=["Admin & Reporting"])
audit_logger = logging.getLogger("claimsync.admin_audit")

DEFAULT_SETTINGS: dict[str, dict[str, Any]] = {
    "ocr_confidence_threshold": {"value": 75, "scope": "OPERATIONAL"},
    "auto_followup_days": {"value": 7, "scope": "OPERATIONAL"},
    "allow_public_registration": {"value": True, "scope": "SYSTEM"},
    "enforce_token_revocation": {"value": True, "scope": "SYSTEM"},
    "max_upload_size_mb": {"value": 10, "scope": "SYSTEM"},
}


def _count_active_by_role(db: Session, role_code: str, *, for_update: bool = False) -> int:
    role = get_role_by_code(db, role_code)
    if role is None:
        return 0
    query = db.query(User).filter(
        User.role_id == role.id,
        User.is_active.is_(True),
    )
    if for_update:
        rows = query.with_for_update().all()
        return len(rows)
    return int(query.count())


def _list_users_impl(
    db: Session,
    current_admin: User,
    role_filter: str | None,
    search: str | None = None,
) -> list[User]:
    query = db.query(User).options(joinedload(User.role))
    if current_admin.role_code == ROLE_ADMIN:
        sa_role = get_role_by_code(db, ROLE_SUPER_ADMIN)
        if sa_role is not None:
            query = query.filter(User.role_id != sa_role.id)

    if role_filter and role_filter.upper() not in ("ALL", "ALL ROLES"):
        mapping = {
            "SUPER ADMIN": ROLE_SUPER_ADMIN,
            "SUPER_ADMIN": ROLE_SUPER_ADMIN,
            "ADMIN": ROLE_ADMIN,
            "CLAIMS OFFICER": ROLE_CLAIMS_OFFICER,
            "CLAIMS_OFFICER": ROLE_CLAIMS_OFFICER,
            "VERIFIER": ROLE_VERIFIER,
            "REVIEWER": ROLE_VERIFIER,
            "CLAIMANT": "CLAIMANT",
        }
        code = mapping.get(role_filter.strip().upper(), role_filter.strip().upper())
        if current_admin.role_code == ROLE_ADMIN and code == ROLE_SUPER_ADMIN:
            return []
        role = get_role_by_code(db, code)
        if role is None:
            return []
        query = query.filter(User.role_id == role.id)

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            (User.email.ilike(pattern)) | (User.full_name.ilike(pattern))
        )

    return query.order_by(User.id.asc()).all()


def _list_roles_for_actor(db: Session, current_admin: User) -> list[RoleResponse]:
    manageable = set(get_manageable_role_codes(current_admin))
    rows = db.query(Role).order_by(Role.id.asc()).all()
    result: list[RoleResponse] = []
    for r in rows:
        if current_admin.role_code == ROLE_ADMIN and r.role_code == ROLE_SUPER_ADMIN:
            continue
        result.append(
            RoleResponse(
                id=r.id,
                role_code=r.role_code,
                role_name=r.role_name,
                description=r.description,
                assignable=(r.role_code in manageable),
            )
        )
    return result


@router.get("/api/admin/roles", response_model=list[RoleResponse])
def admin_list_roles(
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> list[RoleResponse]:
    return _list_roles_for_actor(db, current_admin)


@router.get("/api/roles", response_model=list[RoleResponse])
def list_roles_alias(
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> list[RoleResponse]:
    return _list_roles_for_actor(db, current_admin)


@router.get("/api/admin/staff", response_model=list[UserAuthResponse])
def list_staff_users(
    role: str | None = Query(default=None),
    _admin: User = Depends(require_assignment_role),
    db: Session = Depends(get_db),
) -> list[User]:
    """List active staff accounts for claim officer / verifier assignment (admins only)."""
    target_codes = STAFF_ROLES
    if role and role.strip():
        requested = role.strip().upper()
        if requested not in STAFF_ROLES:
            return []
        target_codes = (requested,)
    roles = db.query(Role).filter(Role.role_code.in_(target_codes)).all()
    role_ids = [r.id for r in roles]
    if not role_ids:
        return []
    return (
        db.query(User)
        .options(joinedload(User.role))
        .filter(User.role_id.in_(role_ids), User.is_active.is_(True))
        .order_by(User.full_name.asc())
        .all()
    )


@router.get("/api/admin/users", response_model=list[UserAuthResponse])
def admin_list_users(
    role: str | None = Query(default=None),
    search: str | None = Query(default=None),
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> list[User]:
    return _list_users_impl(db, current_admin, role, search)


@router.get("/api/users", response_model=list[UserAuthResponse])
def list_users_alias(
    role: str | None = Query(default=None),
    search: str | None = Query(default=None),
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> list[User]:
    return _list_users_impl(db, current_admin, role, search)


@router.post(
    "/api/admin/users",
    response_model=AdminUserCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
def admin_create_user(
    payload: AdminUserCreateRequest,
    request: Request,
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> AdminUserCreateResponse:
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid email address.",
        )

    requested_role_code = payload.role_code.strip().upper()
    role = get_role_by_code(db, requested_role_code)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role '{payload.role_code}'. Must match an existing role in the database.",
        )

    # Enforce hierarchy strictly BEFORE calling Firebase or writing DB
    assert_can_manage_user(
        current_admin,
        target_role_code=role.role_code,
        action="create",
    )

    existing_db_user = db.query(User).filter(User.email == email).first()
    if existing_db_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists in PostgreSQL.",
        )

    full_name = " ".join(
        part for part in (payload.first_name.strip(), payload.last_name.strip()) if part
    ) or email.split("@")[0]

    # Step 1: Create account in Firebase Authentication (never store password in PostgreSQL)
    try:
        fb_user = create_firebase_user(
            email=email,
            display_name=full_name,
            password=payload.initial_password,
            phone_number=payload.phone if payload.phone and payload.phone.startswith("+") else None,
        )
    except FirebaseNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except fb_auth.EmailAlreadyExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists in Firebase Authentication.",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid user details for Firebase Authentication: {exc}",
        ) from exc
    except Exception as exc:
        audit_logger.warning(
            "admin_create_user firebase_error actor_id=%s email=%s error=%s",
            current_admin.id,
            email,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Could not create Firebase Authentication account ({type(exc).__name__}).",
        ) from exc

    # Step 2: Insert PostgreSQL user record + audit log atomically; roll back Firebase user on failure
    now = utc_now()
    new_user = User(
        firebase_uid=str(fb_user.uid),
        email=email,
        first_name=payload.first_name,
        last_name=payload.last_name,
        full_name=full_name,
        phone=payload.phone,
        role_id=role.id,
        role=role,
        is_active=True,
        last_login_at=None,
        created_at=now,
        updated_at=now,
    )
    try:
        db.add(new_user)
        db.flush()
        record_audit_event(
            db,
            event_type="USER_CREATED",
            target_type="user",
            target_id=new_user.id,
            actor=current_admin,
            metadata={"target_email": new_user.email, "role_code": role.role_code},
            request=request,
        )
        db.commit()
        db.refresh(new_user)
    except Exception as exc:
        db.rollback()
        try:
            delete_firebase_user(str(fb_user.uid))
            rollback_note = "Corresponding Firebase account was rolled back."
        except Exception as cleanup_exc:
            audit_logger.error(
                "admin_create_user firebase_rollback_failed uid=%s error=%s",
                fb_user.uid,
                type(cleanup_exc).__name__,
            )
            rollback_note = "Warning: manual cleanup of the Firebase account may be required."
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database error while creating user ({type(exc).__name__}). {rollback_note}",
        ) from exc

    audit_logger.info(
        "admin_user_created actor_id=%s actor_role=%s target_id=%s role=%s",
        current_admin.id,
        current_admin.role_code,
        new_user.id,
        role.role_code,
    )

    msg = (
        f"User created with role {role.role_code}. "
        "No invitation email was sent automatically; the user can set or reset their "
        "password anytime using 'Forgot password?' on the ClaimSync login page."
    )
    return AdminUserCreateResponse(
        **UserAuthResponse.model_validate(new_user).model_dump(),
        message=msg,
    )


@router.patch("/api/admin/users/{user_id}/role", response_model=UserAuthResponse)
def update_user_role(
    user_id: int,
    payload: AdminUserRoleUpdateRequest,
    request: Request,
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> User:
    target = (
        db.query(User).options(joinedload(User.role)).filter(User.id == user_id).first()
    )
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    role = get_role_by_code(db, payload.role_code.strip().upper())
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role '{payload.role_code}'. Must match an existing role in the database.",
        )

    old_role_code = target.role_code
    new_role_code = role.role_code

    # Prevent any self-role modification (both self-demotion and self-promotion)
    if target.id == current_admin.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrators cannot modify their own role.",
        )

    # Enforce hierarchy for BOTH the existing target account and the requested new role
    assert_can_manage_user(
        current_admin,
        target_role_code=new_role_code,
        existing_target=target,
        action="update_role",
    )

    if old_role_code == ROLE_ADMIN and new_role_code != ROLE_ADMIN and target.is_active:
        if _count_active_by_role(db, ROLE_ADMIN, for_update=True) <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote the last active ADMIN account.",
            )

    target.role_id = role.id
    target.role = role
    target.updated_at = utc_now()
    record_audit_event(
        db,
        event_type="USER_ROLE_UPDATED",
        target_type="user",
        target_id=target.id,
        actor=current_admin,
        metadata={
            "target_email": target.email,
            "old_role": old_role_code,
            "new_role": new_role_code,
        },
        request=request,
    )
    db.commit()
    db.refresh(target)

    audit_logger.info(
        "admin_user_role_updated actor_id=%s actor_role=%s target_id=%s old_role=%s new_role=%s",
        current_admin.id,
        current_admin.role_code,
        target.id,
        old_role_code,
        new_role_code,
    )
    return target


@router.patch("/api/admin/users/{user_id}/status", response_model=UserAuthResponse)
def update_user_active_status(
    user_id: int,
    payload: AdminUserStatusUpdateRequest,
    request: Request,
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> User:
    if user_id == current_admin.id and not payload.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account.",
        )

    target = (
        db.query(User).options(joinedload(User.role)).filter(User.id == user_id).first()
    )
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    assert_can_manage_user(
        current_admin,
        existing_target=target,
        action="update_status",
    )

    if target.role_code == ROLE_ADMIN and target.is_active and not payload.is_active:
        if _count_active_by_role(db, ROLE_ADMIN, for_update=True) <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot deactivate the last active ADMIN account.",
            )

    prev_active = target.is_active
    target.is_active = payload.is_active
    target.updated_at = utc_now()
    record_audit_event(
        db,
        event_type="USER_STATUS_UPDATED",
        target_type="user",
        target_id=target.id,
        actor=current_admin,
        metadata={
            "target_email": target.email,
            "previous_is_active": prev_active,
            "is_active": payload.is_active,
            "target_role": target.role_code,
        },
        request=request,
    )
    db.commit()
    db.refresh(target)

    # Best-effort Firebase disable/enable & token revocation so disabled users cannot reuse tokens
    if prev_active != payload.is_active and target.firebase_uid:
        try:
            set_firebase_user_disabled(target.firebase_uid, disabled=(not payload.is_active))
        except Exception as exc:
            audit_logger.warning(
                "firebase_status_sync_failed target_id=%s error=%s",
                target.id,
                type(exc).__name__,
            )

    return target


@router.patch("/api/admin/claims/{claim_identifier}/assign")
def assign_claim_staff(
    claim_identifier: str,
    payload: ClaimAssignRequest,
    request: Request,
    current_user: User = Depends(require_assignment_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    claim = get_claim_by_identifier(db, claim_identifier)
    updates = payload.model_dump(exclude_unset=True)
    if "assigned_officer_id" not in updates and "assigned_verifier_id" not in updates:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide assigned_officer_id and/or assigned_verifier_id.",
        )

    officer: User | None = None
    verifier: User | None = None
    actions: list[str] = []
    meta: dict[str, Any] = {"claim_number": claim.claim_number}

    if "assigned_officer_id" in updates:
        oid = updates["assigned_officer_id"]
        if oid is not None:
            officer = (
                db.query(User)
                .options(joinedload(User.role))
                .filter(User.id == oid)
                .first()
            )
            if officer is None or not officer.is_active:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Assigned officer not found or inactive.",
                )
            if officer.role_code != ROLE_CLAIMS_OFFICER:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Claims officer assignment requires an active CLAIMS_OFFICER account.",
                )
            claim.assigned_officer_id = officer.id
            actions.append(f"Assigned officer: {officer.full_name}")
            meta["assigned_officer_id"] = officer.id
        else:
            claim.assigned_officer_id = None
            actions.append("Officer unassigned")
            meta["assigned_officer_id"] = None

    if "assigned_verifier_id" in updates:
        vid = updates["assigned_verifier_id"]
        if vid is not None:
            verifier = (
                db.query(User)
                .options(joinedload(User.role))
                .filter(User.id == vid)
                .first()
            )
            if verifier is None or not verifier.is_active:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Assigned verifier not found or inactive.",
                )
            if verifier.role_code != ROLE_VERIFIER:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Verifier assignment requires an active VERIFIER account.",
                )
            claim.assigned_verifier_id = verifier.id
            actions.append(f"Assigned verifier: {verifier.full_name}")
            meta["assigned_verifier_id"] = verifier.id
        else:
            claim.assigned_verifier_id = None
            actions.append("Verifier unassigned")
            meta["assigned_verifier_id"] = None

    now = utc_now()
    claim.updated_at = now
    action_text = "; ".join(actions)
    db.add(
        ClaimStatusHistory(
            claim_id=claim.id,
            changed_by_user_id=current_user.id,
            previous_status=claim.status,
            new_status=claim.status,
            action=action_text,
            actor_role=current_user.role_code,
            remarks=payload.remarks,
            is_ai_note=False,
            created_at=now,
        )
    )
    record_audit_event(
        db,
        event_type="CLAIM_ASSIGNED",
        target_type="claim",
        target_id=claim.id,
        actor=current_user,
        metadata=meta,
        request=request,
    )
    db.commit()
    return {
        "claim_id": claim.id,
        "claim_number": claim.claim_number,
        "assigned_officer_id": claim.assigned_officer_id,
        "assigned_officer_name": officer.full_name if officer else None,
        "assigned_verifier_id": claim.assigned_verifier_id,
        "assigned_verifier_name": verifier.full_name if verifier else None,
    }


def _audit_logs_impl(
    db: Session,
    search: str | None,
    *,
    source: str = "all",
    actor_role: str | None = None,
    event_type: str | None = None,
) -> list[dict[str, Any]]:
    q = (search or "").strip().lower()
    role_filter = (actor_role or "").strip().upper()
    event_filter = (event_type or "").strip().upper()
    out: list[dict[str, Any]] = []

    if source in ("all", "security"):
        sec_rows = (
            db.query(AuditLog)
            .options(joinedload(AuditLog.actor))
            .order_by(AuditLog.created_at.desc())
            .limit(200)
            .all()
        )
        for a in sec_rows:
            actor = a.actor.full_name if a.actor else (a.actor_role or "System")
            target = f"{a.target_type}:{a.target_id}" if a.target_id else a.target_type
            details = (
                ", ".join(f"{k}={v}" for k, v in (a.event_metadata or {}).items())
                if isinstance(a.event_metadata, dict)
                else ""
            )
            if role_filter and (a.actor_role or "").upper() != role_filter:
                continue
            if event_filter and a.event_type.upper() != event_filter:
                continue
            if q and not (
                q in actor.lower()
                or q in a.event_type.lower()
                or q in target.lower()
                or q in details.lower()
            ):
                continue
            out.append(
                {
                    "id": f"sec-{a.id}",
                    "source": "security",
                    "timestamp": a.created_at.isoformat(),
                    "dateIso": a.created_at.date().isoformat(),
                    "actor": actor,
                    "actor_role": a.actor_role,
                    "action": a.event_type,
                    "target": target,
                    "details": details or "—",
                    "is_ai_note": False,
                }
            )

    if source in ("all", "claims"):
        rows = (
            db.query(ClaimStatusHistory)
            .options(
                joinedload(ClaimStatusHistory.claim),
                joinedload(ClaimStatusHistory.changed_by),
            )
            .order_by(ClaimStatusHistory.created_at.desc())
            .limit(200)
            .all()
        )
        for h in rows:
            actor = (
                "AI Verification"
                if h.is_ai_note
                else (h.changed_by.full_name if h.changed_by else "System")
            )
            target = h.claim.claim_number if h.claim else str(h.claim_id)
            if role_filter and (h.actor_role or "").upper() != role_filter:
                continue
            if event_filter and h.action.upper() != event_filter:
                continue
            if q and not (
                q in actor.lower() or q in h.action.lower() or q in target.lower()
            ):
                continue
            out.append(
                {
                    "id": f"clm-{h.id}",
                    "source": "claims",
                    "timestamp": h.created_at.isoformat(),
                    "dateIso": h.created_at.date().isoformat(),
                    "actor": actor,
                    "actor_role": h.actor_role,
                    "action": h.action,
                    "target": target,
                    "details": h.remarks or f"{h.previous_status or 'NEW'} → {h.new_status}",
                    "is_ai_note": h.is_ai_note,
                }
            )

    out.sort(key=lambda item: item["timestamp"], reverse=True)
    return out[:250]


@router.get("/api/admin/audit-logs")
def admin_audit_logs(
    search: str | None = Query(default=None),
    source: str = Query(default="all", pattern="^(all|security|claims)$"),
    actor_role: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    _admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return _audit_logs_impl(db, search, source=source, actor_role=actor_role, event_type=event_type)


@router.get("/api/audit-logs")
def audit_logs_alias(
    search: str | None = Query(default=None),
    source: str = Query(default="all", pattern="^(all|security|claims)$"),
    actor_role: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    _admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return _audit_logs_impl(db, search, source=source, actor_role=actor_role, event_type=event_type)


def _summary_impl(db: Session, current_user: User) -> dict[str, Any]:
    query = db.query(Claim).options(joinedload(Claim.policyholder))
    is_admin = current_user.role_code in ADMIN_ROLES
    if not is_admin:
        allowed_claim_ids = get_accessible_claim_ids(db, current_user)
        claims = (
            query.filter(Claim.id.in_(allowed_claim_ids)).order_by(Claim.created_at.desc()).all()
            if allowed_claim_ids
            else []
        )
    else:
        claims = query.order_by(Claim.created_at.desc()).all()

    total = len(claims)
    pending = sum(1 for c in claims if c.status in ("DRAFT", "SUBMITTED", "PENDING_DOCUMENTS"))
    under_review = sum(1 for c in claims if c.status in ("UNDER_REVIEW", "ADDITIONAL_INFO_REQUIRED"))
    approved = sum(1 for c in claims if c.status == "APPROVED")
    rejected = sum(1 for c in claims if c.status == "REJECTED")
    settled = sum(1 for c in claims if c.status == "SETTLED")
    completed = approved + rejected + settled
    flagged = sum(1 for c in claims if c.has_suspicious_flags)
    missing_docs_total = sum(int(c.missing_document_count or 0) for c in claims)
    claims_with_missing = sum(1 for c in claims if (c.missing_document_count or 0) > 0)

    turnarounds = [
        (c.reviewed_at - c.submitted_at).total_seconds() / 86400.0
        for c in claims
        if c.submitted_at is not None and c.reviewed_at is not None
    ]
    avg_turnaround = round(sum(turnarounds) / len(turnarounds), 1) if turnarounds else 0.0

    avg_completeness = (
        round(sum(float(c.completeness_score) for c in claims) / total, 1) if total > 0 else 0.0
    )

    is_claimant = current_user.role_code == ROLE_CLAIMANT
    if is_claimant:
        avg_ocr = None
        ocr_status_rows = []
    elif is_admin:
        avg_ocr = (
            db.query(func.avg(OcrResult.ocr_confidence))
            .filter(OcrResult.is_latest.is_(True), OcrResult.ocr_confidence.isnot(None))
            .scalar()
        )
        ocr_status_rows = (
            db.query(OcrResult.ocr_status, func.count(OcrResult.id))
            .filter(OcrResult.is_latest.is_(True))
            .group_by(OcrResult.ocr_status)
            .all()
        )
    elif claims:
        claim_ids = [c.id for c in claims]
        avg_ocr = (
            db.query(func.avg(OcrResult.ocr_confidence))
            .join(Document, Document.id == OcrResult.document_id)
            .filter(
                Document.claim_id.in_(claim_ids),
                OcrResult.is_latest.is_(True),
                OcrResult.ocr_confidence.isnot(None),
            )
            .scalar()
        )
        ocr_status_rows = (
            db.query(OcrResult.ocr_status, func.count(OcrResult.id))
            .join(Document, Document.id == OcrResult.document_id)
            .filter(
                Document.claim_id.in_(claim_ids),
                OcrResult.is_latest.is_(True),
            )
            .group_by(OcrResult.ocr_status)
            .all()
        )
    else:
        avg_ocr = None
        ocr_status_rows = []
    avg_ocr_val = round(float(avg_ocr), 1) if avg_ocr is not None else 0.0
    ocr_status_counts = {} if is_claimant else {str(st): int(cnt) for st, cnt in ocr_status_rows}

    def pct(n: int) -> int:
        return round((n / total) * 100) if total > 0 else 0

    recent = [
        {
            "id": c.claim_number,
            "db_id": c.id,
            "holder": c.policyholder.full_name if c.policyholder else "—",
            "submitted": c.submitted_at.date().isoformat() if c.submitted_at else "Draft",
            "status": c.status,
            "completeness": f"{float(c.completeness_score):.0f}%",
        }
        for c in claims[:6]
    ]

    ml_report = load_evaluation_report() if is_admin else None
    extra_admin_stats: dict[str, Any] = {}
    if is_admin:
        extra_admin_stats = {
            "total_users": int(db.query(func.count(User.id)).scalar() or 0),
            "pending_recommendations": sum(
                1 for c in claims if c.recommended_action is not None and c.status not in ("APPROVED", "REJECTED", "SETTLED")
            ),
            "role": current_user.role_code,
        }

    return {
        "total_claims": total,
        "pending_claims": pending,
        "under_review_claims": under_review,
        "approved_claims": approved,
        "rejected_claims": rejected,
        "settled_claims": settled,
        "completed_claims": completed,
        "flagged_claims": flagged,
        "missing_documents_total": missing_docs_total,
        "claims_with_missing_docs": claims_with_missing,
        "avgTurnaroundDays": str(avg_turnaround),
        "completenessAvg": f"{avg_completeness}%",
        "ocrAccuracy": None if is_claimant else f"{avg_ocr_val}%",
        "ocr_status_breakdown": ocr_status_counts,
        "status_breakdown": [
            {"label": "Approved / Settled", "percent": pct(approved + settled), "color": "#16a34a"},
            {"label": "Under review", "percent": pct(under_review), "color": "#0d9488"},
            {"label": "Pending", "percent": pct(pending), "color": "#d97706"},
            {"label": "Rejected", "percent": pct(rejected), "color": "#dc2626"},
        ],
        "recent_claims": recent,
        "ml_evaluation": ml_report,
        **extra_admin_stats,
    }


@router.get("/api/followups")
def list_followups(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """
    Live follow-ups & pending-document requests derived from claims,
    verification_results, and claim_status_history (scoped by role & assignment).
    """
    claim_q = db.query(Claim).options(
        joinedload(Claim.assigned_officer),
        joinedload(Claim.policyholder),
    )
    if current_user.role_code not in ADMIN_ROLES:
        allowed_claim_ids = get_accessible_claim_ids(db, current_user)
        if not allowed_claim_ids:
            return []
        claim_q = claim_q.filter(Claim.id.in_(allowed_claim_ids))

    claims = claim_q.order_by(Claim.updated_at.desc()).all()
    is_claimant = current_user.role_code == ROLE_CLAIMANT
    claimant_vr_titles = {
        "MISSING": "Required document needed — please upload the missing document.",
        "MISMATCH": "Document details do not match this claim — please upload the correct document.",
        "DUPLICATE": "Duplicate document uploaded — please check your uploaded files.",
        "UNREADABLE": "We could not read this document clearly — please upload a clearer copy.",
    }
    items: list[dict[str, Any]] = []

    for c in claims:
        owner = "ClaimSync Team" if is_claimant else (c.assigned_officer.full_name if c.assigned_officer else "Unassigned")
        missing_rows = (
            db.query(VerificationResult)
            .filter(
                VerificationResult.claim_id == c.id,
                VerificationResult.verification_status.in_(["MISSING", "MISMATCH", "DUPLICATE", "UNREADABLE"]),
            )
            .all()
        )
        for vr in missing_rows:
            is_resolved = c.status in ("APPROVED", "REJECTED", "SETTLED") or vr.is_human_reviewed
            if is_claimant:
                title = claimant_vr_titles.get(vr.verification_status, "Action required on your claim.")
                category = "action_required"
            else:
                safe_detail = mask_aadhaar_numbers(
                    vr.extracted_value or vr.explanation or "Action required"
                )
                title = f"{vr.check_name}: {safe_detail}"
                category = vr.check_category
            items.append(
                {
                    "id": f"vr-{vr.id}",
                    "claimId": c.claim_number,
                    "title": title,
                    "category": category,
                    "owner": owner,
                    "dueDate": (c.submitted_at.date().isoformat() if c.submitted_at else "—"),
                    "status": "Resolved" if is_resolved else "Open",
                }
            )

        note_rows = (
            db.query(ClaimStatusHistory)
            .options(joinedload(ClaimStatusHistory.changed_by))
            .filter(
                ClaimStatusHistory.claim_id == c.id,
                ClaimStatusHistory.action == "Follow-up requested",
            )
            .order_by(ClaimStatusHistory.created_at.desc())
            .all()
        )
        for h in note_rows:
            items.append(
                {
                    "id": f"hist-{h.id}",
                    "claimId": c.claim_number,
                    "title": h.remarks or h.action,
                    "category": "manual_followup",
                    "owner": "ClaimSync Team" if is_claimant else (h.changed_by.full_name if h.changed_by else owner),
                    "dueDate": h.created_at.date().isoformat(),
                    "status": "Resolved" if c.status in ("APPROVED", "REJECTED", "SETTLED") else "Open",
                }
            )

    return items


@router.post("/api/followups", status_code=status.HTTP_201_CREATED)
def create_followup(
    payload: FollowupCreateRequest,
    request: Request,
    current_user: User = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Record a follow-up request on an accessible claim (admins & assigned claims officer)."""
    if current_user.role_code == ROLE_VERIFIER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verifiers cannot create claim follow-up requests.",
        )

    claim = get_claim_by_identifier(db, payload.claim_id)
    ensure_claim_access(db, current_user, claim)
    now = utc_now()
    detail = payload.title.strip()
    if payload.due_date:
        detail = f"{detail} (Due: {payload.due_date.isoformat()})"
    if payload.remarks and payload.remarks.strip():
        detail = f"{detail} — {payload.remarks.strip()}"

    entry = ClaimStatusHistory(
        claim_id=claim.id,
        changed_by_user_id=current_user.id,
        previous_status=claim.status,
        new_status=claim.status,
        action="Follow-up requested",
        actor_role=current_user.role_code,
        remarks=detail,
        is_ai_note=False,
        created_at=now,
    )
    db.add(entry)
    db.flush()
    record_audit_event(
        db,
        event_type="FOLLOWUP_CREATED",
        target_type="claim",
        target_id=claim.id,
        actor=current_user,
        metadata={"claim_number": claim.claim_number, "title": payload.title.strip()},
        request=request,
    )
    db.commit()
    db.refresh(entry)
    return {
        "id": f"hist-{entry.id}",
        "claimId": claim.claim_number,
        "title": detail,
        "owner": current_user.full_name,
        "dueDate": payload.due_date.isoformat() if payload.due_date else now.date().isoformat(),
        "status": "Open",
    }


@router.get("/api/reports/ml-evaluation")
def get_ml_evaluation_report(
    _admin: User = Depends(require_admin_or_super_admin),
) -> dict[str, Any]:
    """Return actual held-out evaluation metrics from scripts/train_classifier.py (admins only)."""
    report = load_evaluation_report()
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="ML evaluation report not found. Run scripts/train_classifier.py first.",
        )
    return report


@router.get("/api/dashboard/summary")
def dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _summary_impl(db, current_user)


@router.get("/api/reports/summary")
def reports_summary(
    current_user: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _summary_impl(db, current_user)


@router.get("/api/admin/reports/summary")
def admin_reports_summary(
    current_user: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _summary_impl(db, current_user)


# ---------------------------------------------------------------------------
# Persistent System Settings (PostgreSQL `system_settings` table)
#   - OPERATIONAL : readable & writable by ADMIN and SUPER_ADMIN
#   - SYSTEM      : readable by ADMIN/SUPER_ADMIN, writable ONLY by SUPER_ADMIN
# ---------------------------------------------------------------------------
def _load_settings_map(db: Session) -> dict[str, dict[str, Any]]:
    merged = {k: {"key": k, "value": v["value"], "scope": v["scope"], "updated_by_user_id": None, "updated_at": None} for k, v in DEFAULT_SETTINGS.items()}
    rows = db.query(SystemSetting).all()
    for row in rows:
        merged[row.key] = {
            "key": row.key,
            "value": row.value,
            "scope": row.scope,
            "updated_by_user_id": row.updated_by_user_id,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        }
    return merged


@router.get("/api/settings")
def get_system_settings(
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings_map = _load_settings_map(db)
    visible_items = [
        item
        for item in settings_map.values()
        if current_admin.role_code == ROLE_SUPER_ADMIN or item["scope"] == "OPERATIONAL"
    ]
    return {
        "ocr_confidence_threshold": settings_map["ocr_confidence_threshold"]["value"],
        "auto_followup_days": settings_map["auto_followup_days"]["value"],
        "settings": visible_items,
        "can_edit_system_settings": current_admin.role_code == ROLE_SUPER_ADMIN,
        "persistence": "postgresql",
    }


def _parse_strict_int(raw: Any, key: str, min_val: int, max_val: int) -> int:
    if isinstance(raw, bool):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{key} must be a whole number (not boolean).",
        )
    if isinstance(raw, float) or not isinstance(raw, (int, str)):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{key} must be a whole number.",
        )
    if isinstance(raw, str):
        text = raw.strip()
        if not text.lstrip("-").isdigit():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"{key} must be a whole number.",
            )
        val = int(text)
    else:
        val = raw
    if not (min_val <= val <= max_val):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{key} must be between {min_val} and {max_val}.",
        )
    return val


def _parse_strict_bool(raw: Any, key: str) -> bool:
    if not isinstance(raw, bool):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{key} must be a boolean (true or false).",
        )
    return raw


@router.put("/api/settings")
def update_system_settings(
    payload: dict[str, Any],
    request: Request,
    current_admin: User = Depends(require_admin_or_super_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings_map = _load_settings_map(db)
    pending_updates: list[tuple[str, Any, str]] = []

    if "ocr_confidence_threshold" in payload:
        ocr_val = _parse_strict_int(payload["ocr_confidence_threshold"], "ocr_confidence_threshold", 0, 100)
        pending_updates.append(("ocr_confidence_threshold", ocr_val, "OPERATIONAL"))

    if "auto_followup_days" in payload:
        followup_val = _parse_strict_int(payload["auto_followup_days"], "auto_followup_days", 1, 90)
        pending_updates.append(("auto_followup_days", followup_val, "OPERATIONAL"))

    # Structured updates list: [{"key": "...", "value": ..., "scope": "SYSTEM"|"OPERATIONAL"}]
    if isinstance(payload.get("settings"), list):
        for item in payload["settings"]:
            if not isinstance(item, dict) or not item.get("key"):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Each setting item must include a 'key' and 'value'.",
                )
            key = str(item["key"]).strip()
            existing_meta = settings_map.get(key)
            scope = str(item.get("scope") or (existing_meta["scope"] if existing_meta else "OPERATIONAL")).strip().upper()
            if scope not in ("SYSTEM", "OPERATIONAL"):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid setting scope '{scope}'. Must be SYSTEM or OPERATIONAL.",
                )
            if existing_meta and existing_meta["scope"] == "SYSTEM" and scope != "SYSTEM":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Cannot downgrade scope of SYSTEM setting '{key}'.",
                )
            if key == "ocr_confidence_threshold":
                item_val: Any = _parse_strict_int(item.get("value"), key, 0, 100)
            elif key == "auto_followup_days":
                item_val = _parse_strict_int(item.get("value"), key, 1, 90)
            elif key == "max_upload_size_mb":
                item_val = _parse_strict_int(item.get("value"), key, 1, 50)
            elif key in ("allow_public_registration", "enforce_token_revocation"):
                item_val = _parse_strict_bool(item.get("value"), key)
            else:
                item_val = item.get("value")
            pending_updates.append((key, item_val, scope))

    # Enforce SYSTEM scope strictly on SUPER_ADMIN before writing any row
    for key, _val, scope in pending_updates:
        if scope == "SYSTEM" and current_admin.role_code != ROLE_SUPER_ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Only SUPER_ADMIN may modify SYSTEM setting '{key}'.",
            )

    if not pending_updates:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No valid settings provided to update.",
        )

    now = utc_now()
    for key, val, scope in pending_updates:
        row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
        if row is None:
            db.add(
                SystemSetting(
                    key=key,
                    value=val,
                    scope=scope,
                    updated_by_user_id=current_admin.id,
                    updated_at=now,
                )
            )
        else:
            row.value = val
            row.scope = scope
            row.updated_by_user_id = current_admin.id
            row.updated_at = now

    record_audit_event(
        db,
        event_type="SYSTEM_SETTINGS_UPDATED",
        target_type="system_settings",
        target_id=",".join(k for k, _, _ in pending_updates)[:128],
        actor=current_admin,
        metadata={
            "updated_keys": [k for k, _, _ in pending_updates],
            "scopes": {k: s for k, _, s in pending_updates},
        },
        request=request,
    )
    db.commit()

    refreshed = _load_settings_map(db)
    visible_items = [
        item
        for item in refreshed.values()
        if current_admin.role_code == ROLE_SUPER_ADMIN or item["scope"] == "OPERATIONAL"
    ]
    return {
        "ocr_confidence_threshold": refreshed["ocr_confidence_threshold"]["value"],
        "auto_followup_days": refreshed["auto_followup_days"]["value"],
        "settings": visible_items,
        "can_edit_system_settings": current_admin.role_code == ROLE_SUPER_ADMIN,
        "persistence": "postgresql",
        "message": "Settings saved to PostgreSQL.",
    }
