"""Policy management & claimant self-service policy verification/linking routes."""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from database import get_db
from models import Nominee, Policy, Policyholder, User, utc_now
from schemas import (
    NomineeResponse,
    PolicyCreate,
    PolicyLinkRequest,
    PolicyLinkResponse,
    PolicyLookupResponse,
    PolicyResponse,
    PolicyUpdate,
)
from services.audit import record_audit_event
from services.firebase_auth import (
    ADMIN_ROLES,
    STAFF_ROLES,
    get_current_user,
    require_claimant,
    require_master_data_writer,
)
from utils.helpers import ensure_policy_access, get_accessible_policy_ids
from utils.pii import mask_person_name, mask_phone_number

router = APIRouter(prefix="/api/policies", tags=["Policies"])

_POLICY_NUMBER_LOOKUP_RE = re.compile(r"^[A-Za-z0-9\-_/\.]{3,64}$")
# In-memory sliding-window rate limiter per authenticated claimant (single-process).
# For multi-worker deployments, enforce an equivalent limit via Redis or API gateway.
_LOOKUP_RATE_LIMIT = 15
_LOOKUP_RATE_WINDOW_SECONDS = 60.0
_lookup_hits: dict[int, deque[float]] = defaultdict(deque)
_lookup_lock = threading.Lock()


def reset_policy_lookup_rate_limit() -> None:
    """Clear in-memory policy lookup rate-limit counters (intended for tests)."""
    with _lookup_lock:
        _lookup_hits.clear()


def _enforce_policy_lookup_rate_limit(user_id: int) -> None:
    now = time.monotonic()
    cutoff = now - _LOOKUP_RATE_WINDOW_SECONDS
    with _lookup_lock:
        bucket = _lookup_hits[user_id]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= _LOOKUP_RATE_LIMIT:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many policy lookup attempts. Please wait a minute and try again.",
                headers={"Retry-After": str(int(_LOOKUP_RATE_WINDOW_SECONDS))},
            )
        bucket.append(now)


def _resolve_user_relationship(
    db: Session,
    policy: Policy,
    current_user: User | None,
) -> str | None:
    if current_user is None:
        return None
    if current_user.role_code in STAFF_ROLES:
        return "STAFF"
    is_holder = policy.policyholder is not None and policy.policyholder.user_id == current_user.id
    is_nominee = (
        db.query(Nominee.id)
        .filter(Nominee.policy_id == policy.id, Nominee.user_id == current_user.id)
        .first()
        is not None
    )
    if is_holder and is_nominee:
        return "BOTH"
    if is_holder:
        return "POLICYHOLDER"
    if is_nominee:
        return "NOMINEE"
    return None


def _serialize_policy(
    policy: Policy,
    *,
    db: Session | None = None,
    current_user: User | None = None,
    relationship: str | None = None,
) -> PolicyResponse:
    resp = PolicyResponse.model_validate(policy)
    resp.policyholder_name = policy.policyholder.full_name if policy.policyholder else None
    if relationship is not None:
        resp.user_relationship = relationship
    elif db is not None and current_user is not None:
        resp.user_relationship = _resolve_user_relationship(db, policy, current_user)
    return resp


def _normalize_name(value: str | None) -> str:
    return re.sub(r"\s+", " ", (value or "").strip()).lower()


def _normalize_phone(value: str | None) -> str:
    digits = re.sub(r"\D+", "", value or "")
    # Compare last 10 digits when a country code like +91 is included
    if len(digits) > 10 and digits.startswith("91"):
        digits = digits[-10:]
    return digits


@router.get("", response_model=list[PolicyResponse])
def list_policies(
    search: str | None = Query(default=None),
    policy_status: str | None = Query(default=None, alias="status"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[PolicyResponse]:
    query = db.query(Policy).options(joinedload(Policy.policyholder))
    if current_user.role_code not in ADMIN_ROLES:
        allowed_ids = get_accessible_policy_ids(db, current_user)
        if not allowed_ids:
            return []
        query = query.filter(Policy.id.in_(allowed_ids))

    if policy_status and policy_status.upper() != "ALL":
        query = query.filter(Policy.status == policy_status.upper())

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            (Policy.policy_number.ilike(pattern)) | (Policy.plan_name.ilike(pattern))
        )

    rows = query.order_by(Policy.created_at.desc()).all()
    return [_serialize_policy(p, db=db, current_user=current_user) for p in rows]


@router.post("/link", response_model=PolicyLinkResponse)
def link_existing_policy(
    payload: PolicyLinkRequest,
    request: Request,
    current_user: User = Depends(require_claimant),
    db: Session = Depends(get_db),
) -> PolicyLinkResponse:
    """
    Verify identity and link an EXISTING policy to the authenticated CLAIMANT either as:
    - POLICYHOLDER (sets policyholders.user_id = current_user.id), OR
    - NOMINEE (sets nominees.user_id = current_user.id without altering policyholders.user_id).
    Never creates arbitrary policies or changes policy ownership.
    """
    generic_fail = HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=(
            "Policy verification failed. Please check the policy number, policyholder name, "
            "date of birth, and registered mobile number."
        ),
    )

    policy = (
        db.query(Policy)
        .filter(func.lower(Policy.policy_number) == payload.policy_number.strip().lower())
        .first()
    )
    if policy is None:
        raise generic_fail

    # Lock policyholder row to prevent concurrent duplicate linking
    policyholder = (
        db.query(Policyholder)
        .filter(Policyholder.id == policy.policyholder_id)
        .with_for_update()
        .first()
    )
    if policyholder is None:
        raise generic_fail

    # Fail closed if stored verification fields are missing
    if policyholder.date_of_birth is None or not policyholder.phone:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "This policy cannot be self-linked because verification details are incomplete. "
                "Please contact an administrator."
            ),
        )

    name_ok = _normalize_name(payload.policyholder_name) == _normalize_name(policyholder.full_name)
    dob_ok = payload.date_of_birth == policyholder.date_of_birth
    phone_ok = bool(_normalize_phone(payload.phone)) and (
        _normalize_phone(payload.phone) == _normalize_phone(policyholder.phone)
    )
    if not (name_ok and dob_ok and phone_ok):
        raise generic_fail

    link_type = payload.link_type.upper()

    # ---------- PATH A: NOMINEE LINKING (does NOT modify policyholders.user_id) ----------
    if link_type == "NOMINEE":
        if policyholder.user_id == current_user.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Your account is already linked as the Policyholder for this policy. "
                    "A policyholder cannot also link themselves as a nominee."
                ),
            )
        if not payload.nominee_name:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Please enter your registered nominee name to verify your nominee record.",
            )

        nominee_rows = (
            db.query(Nominee)
            .filter(Nominee.policy_id == policy.id)
            .with_for_update()
            .all()
        )
        matching_nominees = [
            n
            for n in nominee_rows
            if _normalize_name(n.full_name) == _normalize_name(payload.nominee_name)
        ]
        if payload.nominee_phone:
            norm_req_phone = _normalize_phone(payload.nominee_phone)
            matching_nominees = [
                n for n in matching_nominees if n.phone and _normalize_phone(n.phone) == norm_req_phone
            ]
        if payload.nominee_date_of_birth is not None:
            matching_nominees = [
                n
                for n in matching_nominees
                if n.date_of_birth == payload.nominee_date_of_birth
            ]

        if not matching_nominees:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Nominee verification failed. No matching nominee record was found "
                    "on this policy."
                ),
            )
        if len(matching_nominees) > 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Multiple nominee records matched this name. Please also provide the "
                    "registered nominee mobile number or date of birth, or contact an administrator."
                ),
            )

        target_nominee = matching_nominees[0]
        if target_nominee.user_id == current_user.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This policy is already linked to your account as a nominee.",
            )
        if target_nominee.user_id is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "This nominee record is already linked to another account. "
                    "Contact an administrator."
                ),
            )

        target_nominee.user_id = current_user.id
        target_nominee.updated_at = utc_now()
        record_audit_event(
            db,
            event_type="POLICY_LINKED_NOMINEE",
            target_type="policy",
            target_id=policy.id,
            actor=current_user,
            metadata={"policy_number": policy.policy_number, "nominee_id": target_nominee.id},
            request=request,
        )
        db.commit()
        db.refresh(target_nominee)
        db.refresh(policy)
        policy.policyholder = policyholder

        return PolicyLinkResponse(
            message=(
                f"Policy {policy.policy_number} has been verified and linked to your account "
                f"as Registered Nominee ({target_nominee.full_name})."
            ),
            relationship="NOMINEE",
            policy=_serialize_policy(policy, relationship="NOMINEE"),
            nominee=NomineeResponse.model_validate(target_nominee),
        )

    # ---------- PATH B: POLICYHOLDER LINKING ----------
    if policyholder.user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This policy is already linked to your account.",
        )

    existing_nominee_link = (
        db.query(Nominee)
        .filter(Nominee.policy_id == policy.id, Nominee.user_id == current_user.id)
        .first()
    )
    if existing_nominee_link is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This policy is already linked to your account as a nominee. "
                "A nominee cannot convert their link to policyholder."
            ),
        )

    if policyholder.user_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This policy is already linked to another account. Contact an administrator.",
        )

    other_profile = (
        db.query(Policyholder).filter(Policyholder.user_id == current_user.id).first()
    )
    if other_profile is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Your account is already linked to a different policyholder profile. "
                "Contact an administrator to link additional policies."
            ),
        )

    policyholder.user_id = current_user.id
    policyholder.updated_at = utc_now()
    record_audit_event(
        db,
        event_type="POLICY_LINKED_POLICYHOLDER",
        target_type="policy",
        target_id=policy.id,
        actor=current_user,
        metadata={"policy_number": policy.policy_number, "policyholder_id": policyholder.id},
        request=request,
    )
    db.commit()
    db.refresh(policy)
    policy.policyholder = policyholder

    return PolicyLinkResponse(
        message=(
            f"Policy {policy.policy_number} has been verified and linked to your account "
            f"as Policyholder."
        ),
        relationship="POLICYHOLDER",
        policy=_serialize_policy(policy, relationship="POLICYHOLDER"),
    )


@router.post("", response_model=PolicyResponse, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreate,
    request: Request,
    current_admin: User = Depends(require_master_data_writer),
    db: Session = Depends(get_db),
) -> PolicyResponse:
    ph = db.query(Policyholder).filter(Policyholder.id == payload.policyholder_id).first()
    if ph is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policyholder not found.",
        )

    existing = db.query(Policy).filter(Policy.policy_number == payload.policy_number.strip()).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A policy with this policy_number already exists.",
        )

    now = utc_now()
    policy = Policy(
        policy_number=payload.policy_number.strip(),
        policyholder_id=payload.policyholder_id,
        plan_name=payload.plan_name.strip(),
        policy_type=payload.policy_type.strip(),
        sum_assured=payload.sum_assured,
        premium_amount=payload.premium_amount,
        premium_frequency=payload.premium_frequency,
        start_date=payload.start_date,
        maturity_date=payload.maturity_date,
        status=payload.status,
        created_at=now,
        updated_at=now,
    )
    db.add(policy)
    db.flush()
    record_audit_event(
        db,
        event_type="POLICY_CREATED",
        target_type="policy",
        target_id=policy.id,
        actor=current_admin,
        metadata={"policy_number": policy.policy_number, "policyholder_id": policy.policyholder_id, "status": policy.status},
        request=request,
    )
    db.commit()
    db.refresh(policy)
    policy.policyholder = ph
    return _serialize_policy(policy)


@router.get("/lookup", response_model=PolicyLookupResponse)
def lookup_policy_for_linking(
    policy_number: str = Query(..., min_length=1, max_length=100),
    current_user: User = Depends(require_claimant),
    db: Session = Depends(get_db),
) -> PolicyLookupResponse:
    """
    Authenticated CLAIMANT-only policy preview for the Register / Link Existing Policy form.

    Returns ONLY non-sensitive metadata (plan name, type, status, masked policyholder name,
    and masked last-4 phone). Never exposes full DOB, full mobile, email, address, policy
    values, or whether the policyholder already has a ClaimSync account.
    """
    _enforce_policy_lookup_rate_limit(current_user.id)

    cleaned_number = policy_number.strip()
    if not _POLICY_NUMBER_LOOKUP_RE.fullmatch(cleaned_number):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enter a valid policy number (3 to 64 characters).",
        )

    generic_not_found = HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="No eligible policy was found for the provided policy number.",
    )

    policy = (
        db.query(Policy)
        .options(joinedload(Policy.policyholder))
        .filter(func.lower(Policy.policy_number) == cleaned_number.lower())
        .first()
    )
    if policy is None or policy.policyholder is None:
        raise generic_not_found

    # Match link endpoint fail-closed rule without disclosing why a policy is ineligible
    if policy.policyholder.date_of_birth is None or not policy.policyholder.phone:
        raise generic_not_found

    return PolicyLookupResponse(
        found=True,
        policy_number=policy.policy_number,
        plan_name=policy.plan_name,
        policy_type=policy.policy_type,
        status=policy.status,
        policyholder_name_masked=mask_person_name(policy.policyholder.full_name),
        phone_masked=mask_phone_number(policy.policyholder.phone),
    )


@router.get("/{policy_identifier}", response_model=PolicyResponse)
def get_policy(
    policy_identifier: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PolicyResponse:
    query = db.query(Policy).options(joinedload(Policy.policyholder))
    policy = (
        query.filter(Policy.id == int(policy_identifier)).first()
        if policy_identifier.isdigit()
        else None
    )
    if policy is None:
        policy = query.filter(
            func.lower(Policy.policy_number) == policy_identifier.strip().lower()
        ).first()
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")

    ensure_policy_access(db, current_user, policy)
    return _serialize_policy(policy, db=db, current_user=current_user)


@router.patch("/{policy_id}", response_model=PolicyResponse)
def update_policy(
    policy_id: int,
    payload: PolicyUpdate,
    request: Request,
    current_admin: User = Depends(require_master_data_writer),
    db: Session = Depends(get_db),
) -> PolicyResponse:
    policy = (
        db.query(Policy)
        .options(joinedload(Policy.policyholder))
        .filter(Policy.id == policy_id)
        .first()
    )
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")

    updates = payload.model_dump(exclude_unset=True)
    for key, value in updates.items():
        setattr(policy, key, value)
    policy.updated_at = utc_now()
    record_audit_event(
        db,
        event_type="POLICY_UPDATED",
        target_type="policy",
        target_id=policy.id,
        actor=current_admin,
        metadata={"policy_number": policy.policy_number, "updated_fields": sorted(updates.keys())},
        request=request,
    )
    db.commit()
    db.refresh(policy)
    return _serialize_policy(policy)
