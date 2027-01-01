"""
Nominee management routes.

Locks the parent policy row (SELECT ... FOR UPDATE) inside a transaction whenever
creating or updating a nominee so total share_percentage per policy never exceeds 100%.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from database import get_db
from models import Nominee, Policy, Policyholder, Role, User, utc_now
from schemas import ClaimantOptionResponse, NomineeCreate, NomineeResponse, NomineeUpdate
from services.audit import record_audit_event
from services.firebase_auth import (
    ADMIN_ROLES,
    ROLE_CLAIMANT,
    STAFF_ROLES,
    get_current_user,
    require_master_data_writer,
)
from utils.helpers import (
    ensure_policy_access,
    get_accessible_policy_ids,
    lock_policy_for_nominee_mutation,
    validate_nominee_share_total,
    validate_single_primary_nominee,
)

router = APIRouter(tags=["Nominees"])


def _is_policyholder_owner(db: Session, current_user: User, policy: Policy) -> bool:
    ph = (
        db.query(Policyholder)
        .filter(Policyholder.id == policy.policyholder_id, Policyholder.user_id == current_user.id)
        .first()
    )
    return ph is not None


@router.get("/api/nominees", response_model=list[NomineeResponse])
def list_nominees(
    policy_id: int | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Nominee]:
    query = db.query(Nominee)
    is_admin = current_user.role_code in ADMIN_ROLES
    is_staff = current_user.role_code in STAFF_ROLES
    if policy_id is not None:
        policy = db.query(Policy).filter(Policy.id == policy_id).first()
        if policy is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Policy not found.",
            )
        ensure_policy_access(db, current_user, policy)
        query = query.filter(Nominee.policy_id == policy_id)
        if not is_staff and not _is_policyholder_owner(db, current_user, policy):
            # Nominee claimants only see their own nominee record(s) on a shared policy
            query = query.filter(Nominee.user_id == current_user.id)
    elif not is_admin:
        allowed_policy_ids = get_accessible_policy_ids(db, current_user)
        if not allowed_policy_ids:
            return []
        query = query.filter(Nominee.policy_id.in_(allowed_policy_ids))
        if not is_staff:
            owned_policyholder = (
                db.query(Policyholder).filter(Policyholder.user_id == current_user.id).first()
            )
            owned_policy_ids = (
                [r[0] for r in db.query(Policy.id).filter(Policy.policyholder_id == owned_policyholder.id).all()]
                if owned_policyholder is not None
                else []
            )
            if owned_policy_ids:
                query = query.filter(
                    (Nominee.policy_id.in_(owned_policy_ids)) | (Nominee.user_id == current_user.id)
                )
            else:
                query = query.filter(Nominee.user_id == current_user.id)

    return query.order_by(Nominee.policy_id, Nominee.is_primary.desc(), Nominee.id).all()


def _validate_linked_claimant_user(db: Session, user_id: int) -> User:
    """Ensure a nominee can only be linked to an existing, active CLAIMANT user."""
    user = (
        db.query(User)
        .options(joinedload(User.role))
        .filter(User.id == user_id)
        .first()
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Linked user not found.",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot link a nominee to an inactive user account.",
        )
    if user.role_code != ROLE_CLAIMANT:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Only users with the '{ROLE_CLAIMANT}' role may be linked to a nominee record "
                f"(selected account has role '{user.role_code}')."
            ),
        )
    return user


@router.get("/api/nominees/claimant-options", response_model=list[ClaimantOptionResponse])
def list_claimant_options(
    search: str | None = Query(default=None),
    _admin: User = Depends(require_master_data_writer),
    db: Session = Depends(get_db),
) -> list[User]:
    """Return active CLAIMANT accounts (id, full_name, email only) for nominee linking."""
    claimant_role = db.query(Role).filter(Role.role_code == ROLE_CLAIMANT).first()
    if claimant_role is None:
        return []
    query = db.query(User).filter(
        User.role_id == claimant_role.id,
        User.is_active.is_(True),
    )
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            (User.full_name.ilike(pattern)) | (User.email.ilike(pattern))
        )
    return query.order_by(User.full_name.asc(), User.email.asc()).all()


@router.get("/api/policies/{policy_id}/nominees", response_model=list[NomineeResponse])
def list_policy_nominees(
    policy_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Nominee]:
    policy = db.query(Policy).filter(Policy.id == policy_id).first()
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    ensure_policy_access(db, current_user, policy)
    query = db.query(Nominee).filter(Nominee.policy_id == policy_id)
    if current_user.role_code not in STAFF_ROLES and not _is_policyholder_owner(
        db, current_user, policy
    ):
        query = query.filter(Nominee.user_id == current_user.id)
    return query.order_by(Nominee.is_primary.desc(), Nominee.id).all()


def _handle_nominee_integrity_error(db: Session, exc: IntegrityError) -> None:
    """Roll back the failed transaction and raise a safe HTTP error without SQL internals."""
    db.rollback()
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    text = str(orig or "").lower()

    if code == "23505" or "unique" in text or "duplicate key" in text:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "A nominee conflict occurred (for example, this policy already has a "
                "primary nominee). Refresh and try again."
            ),
        ) from None
    if code == "23503":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The referenced policy or linked user account is invalid.",
        ) from None
    if code == "23514":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Nominee data violates a validation constraint.",
        ) from None
    if code == "23502":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A required nominee field is missing.",
        ) from None
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Nominee record could not be saved due to a data integrity constraint.",
    ) from None


@router.post(
    "/api/nominees",
    response_model=NomineeResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_nominee(
    payload: NomineeCreate,
    request: Request,
    current_admin: User = Depends(require_master_data_writer),
    db: Session = Depends(get_db),
) -> Nominee:
    if payload.user_id is not None:
        _validate_linked_claimant_user(db, payload.user_id)

    # Lock parent policy row once for BOTH share total and single-primary checks
    lock_policy_for_nominee_mutation(db, payload.policy_id)
    validate_nominee_share_total(
        db,
        payload.policy_id,
        payload.share_percentage,
        policy_locked=True,
    )
    if payload.is_primary:
        validate_single_primary_nominee(db, payload.policy_id, policy_locked=True)

    now = utc_now()
    nominee = Nominee(
        policy_id=payload.policy_id,
        user_id=payload.user_id,
        full_name=payload.full_name,
        relationship_to_insured=payload.relationship_to_insured,
        date_of_birth=payload.date_of_birth,
        phone=payload.phone,
        email=payload.email,
        address=payload.address,
        id_proof_type=payload.id_proof_type,
        id_proof_last4=payload.id_proof_last4,
        share_percentage=payload.share_percentage,
        is_primary=payload.is_primary,
        created_at=now,
        updated_at=now,
    )
    try:
        db.add(nominee)
        db.flush()
        record_audit_event(
            db,
            event_type="NOMINEE_CREATED",
            target_type="nominee",
            target_id=nominee.id,
            actor=current_admin,
            metadata={"policy_id": nominee.policy_id, "linked_user_id": nominee.user_id, "share_percentage": str(nominee.share_percentage)},
            request=request,
        )
        db.commit()
    except IntegrityError as exc:
        _handle_nominee_integrity_error(db, exc)
    db.refresh(nominee)
    return nominee


_NON_NULLABLE_UPDATE_FIELDS = (
    "full_name",
    "relationship_to_insured",
    "share_percentage",
    "is_primary",
)


def _update_nominee_impl(
    nominee_id: int,
    payload: NomineeUpdate,
    request: Request,
    current_admin: User,
    db: Session,
) -> Nominee:
    nominee = db.query(Nominee).filter(Nominee.id == nominee_id).first()
    if nominee is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Nominee not found.")

    updates = payload.model_dump(exclude_unset=True)
    for required_field in _NON_NULLABLE_UPDATE_FIELDS:
        if required_field in updates and updates[required_field] is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Field '{required_field}' cannot be null.",
            )

    if "user_id" in updates and updates["user_id"] is not None:
        _validate_linked_claimant_user(db, updates["user_id"])

    needs_policy_lock = (
        ("share_percentage" in updates and updates["share_percentage"] is not None)
        or (updates.get("is_primary") is True)
    )
    if needs_policy_lock:
        lock_policy_for_nominee_mutation(db, nominee.policy_id)

    if "share_percentage" in updates and updates["share_percentage"] is not None:
        validate_nominee_share_total(
            db,
            nominee.policy_id,
            updates["share_percentage"],
            exclude_nominee_id=nominee.id,
            policy_locked=True,
        )

    if updates.get("is_primary") is True:
        validate_single_primary_nominee(
            db,
            nominee.policy_id,
            exclude_nominee_id=nominee.id,
            policy_locked=True,
        )

    try:
        for key, value in updates.items():
            setattr(nominee, key, value)
        nominee.updated_at = utc_now()
        record_audit_event(
            db,
            event_type="NOMINEE_UPDATED",
            target_type="nominee",
            target_id=nominee.id,
            actor=current_admin,
            metadata={"policy_id": nominee.policy_id, "updated_fields": sorted(updates.keys())},
            request=request,
        )
        db.commit()
    except IntegrityError as exc:
        _handle_nominee_integrity_error(db, exc)
    db.refresh(nominee)
    return nominee


@router.patch("/api/nominees/{nominee_id}", response_model=NomineeResponse)
def update_nominee(
    nominee_id: int,
    payload: NomineeUpdate,
    request: Request,
    current_admin: User = Depends(require_master_data_writer),
    db: Session = Depends(get_db),
) -> Nominee:
    return _update_nominee_impl(nominee_id, payload, request, current_admin, db)
