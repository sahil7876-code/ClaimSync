"""
Claim registration, tracking, completeness, review queue, recommendation,
and status update routes (five-role RBAC).

Rules enforced:
- CLAIMANT: own/nominee policies and claims only; cannot view internal staff remarks.
- CLAIMS_OFFICER: strictly assigned claims (`assigned_officer_id == user.id`); can review,
  request documents/info, and submit recommendations. CANNOT approve, reject, or settle.
- VERIFIER: strictly assigned verification tasks (`assigned_verifier_id == user.id`);
  CANNOT change claim status, create claims, edit drafts, recommend, or decide.
- ADMIN / SUPER_ADMIN: full claim oversight and final human decisions
  (APPROVED, REJECTED, SETTLED) with decided_by_user_id + decided_at.
- Status transitions follow an explicit state machine.
- Important actions write to both claim_status_history and append-only audit_logs.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from database import get_db
from models import (
    Claim,
    ClaimStatusHistory,
    ClaimType,
    Document,
    DocumentType,
    OcrResult,
    Policy,
    User,
    VerificationResult,
    utc_now,
)
from schemas import (
    ClaimCreate,
    ClaimDetailResponse,
    ClaimDraftUpdate,
    ClaimMatchResult,
    ClaimRecommendationRequest,
    ClaimResponse,
    ClaimStatusHistoryResponse,
    ClaimStatusUpdateRequest,
    ClaimTypeResponse,
    DocumentSummaryResponse,
    DocumentTypeResponse,
    VerificationResultResponse,
)
from services.audit import record_audit_event
from services.verification import compute_claim_match_for_document
from services.firebase_auth import (
    ADMIN_ROLES,
    DECISION_ROLES,
    ROLE_CLAIMANT,
    ROLE_CLAIMS_OFFICER,
    ROLE_VERIFIER,
    ensure_claim_access,
    get_current_user,
    require_claim_creator,
    require_staff,
    require_verification_role,
    resolve_claim_submission_ownership,
)
from utils.helpers import (
    compute_claim_completeness,
    generate_claim_number,
    get_accessible_claim_ids,
    get_claim_by_identifier,
)
from utils.pii import mask_verification_result_dict

router = APIRouter(tags=["Claims"])

FINAL_DECISION_STATUSES = {"APPROVED", "REJECTED", "SETTLED"}

ALLOWED_STATUS_TRANSITIONS: dict[str, set[str]] = {
    "DRAFT": {"SUBMITTED"},
    "SUBMITTED": {"UNDER_REVIEW", "PENDING_DOCUMENTS", "ADDITIONAL_INFO_REQUIRED", "APPROVED", "REJECTED"},
    "PENDING_DOCUMENTS": {"SUBMITTED", "UNDER_REVIEW", "ADDITIONAL_INFO_REQUIRED", "APPROVED", "REJECTED"},
    "ADDITIONAL_INFO_REQUIRED": {"SUBMITTED", "UNDER_REVIEW", "PENDING_DOCUMENTS", "APPROVED", "REJECTED"},
    "UNDER_REVIEW": {"PENDING_DOCUMENTS", "ADDITIONAL_INFO_REQUIRED", "APPROVED", "REJECTED"},
    "APPROVED": {"SETTLED"},
    "REJECTED": set(),
    "SETTLED": set(),
}


def _serialize_claim(claim: Claim, *, for_claimant: bool = False) -> ClaimResponse:
    return ClaimResponse(
        id=claim.id,
        claim_number=claim.claim_number,
        policy_id=claim.policy_id,
        policy_number=claim.policy.policy_number if claim.policy else None,
        policyholder_id=claim.policyholder_id,
        policyholder_name=claim.policyholder.full_name if claim.policyholder else None,
        claimant_user_id=claim.claimant_user_id,
        nominee_id=claim.nominee_id,
        claim_type_id=claim.claim_type_id,
        claim_type_name=claim.claim_type.name if claim.claim_type else None,
        assigned_officer_id=None if for_claimant else claim.assigned_officer_id,
        assigned_officer_name=(
            None
            if for_claimant
            else (claim.assigned_officer.full_name if claim.assigned_officer else None)
        ),
        assigned_verifier_id=None if for_claimant else claim.assigned_verifier_id,
        assigned_verifier_name=(
            None
            if for_claimant
            else (claim.assigned_verifier.full_name if claim.assigned_verifier else None)
        ),
        incident_date=claim.incident_date,
        claim_amount=claim.claim_amount,
        description=claim.description,
        intake_notes=None if for_claimant else claim.intake_notes,
        status=claim.status,
        priority=claim.priority,
        completeness_score=claim.completeness_score,
        missing_document_count=claim.missing_document_count,
        has_suspicious_flags=claim.has_suspicious_flags,
        admin_remarks=None if for_claimant else claim.admin_remarks,
        recommended_action=None if for_claimant else claim.recommended_action,
        recommended_by_user_id=None if for_claimant else claim.recommended_by_user_id,
        recommended_by_name=(
            None
            if for_claimant
            else (claim.recommended_by_user.full_name if claim.recommended_by_user else None)
        ),
        recommended_at=None if for_claimant else claim.recommended_at,
        recommendation_remarks=None if for_claimant else claim.recommendation_remarks,
        decided_by_user_id=None if for_claimant else claim.decided_by_user_id,
        decided_at=claim.decided_at,
        decision_reason=claim.decision_reason,
        submitted_at=claim.submitted_at,
        reviewed_at=claim.reviewed_at,
        created_at=claim.created_at,
    )


def _serialize_doc_summary(
    db: Session,
    doc: Document,
    *,
    allowed_claim_ids: set[int] | None = None,
    current_user: User | None = None,
) -> DocumentSummaryResponse:
    from routes.documents import _check_document_delete_eligibility, derive_claimant_document_status

    latest_ocr = (
        db.query(OcrResult)
        .filter(OcrResult.document_id == doc.id, OcrResult.is_latest.is_(True))
        .first()
    )
    doc_type = doc.classified_document_type or doc.declared_document_type
    cls_conf = doc.analysis.classification_confidence if doc.analysis else None
    dup_ref_id = doc.duplicate_of_document_id
    if dup_ref_id is not None and allowed_claim_ids is not None:
        ref_claim_id = (
            db.query(Document.claim_id).filter(Document.id == dup_ref_id).scalar()
        )
        if ref_claim_id not in allowed_claim_ids:
            dup_ref_id = None
    can_del = False
    if current_user is not None and doc.claim is not None:
        can_del = _check_document_delete_eligibility(
            db, doc, doc.claim, current_user, raise_on_deny=False
        )
    claim_match_dict: dict[str, Any] | None = None
    if latest_ocr is not None:
        claim_match_dict = compute_claim_match_for_document(db, doc, claim=doc.claim)
    is_claimant = current_user is not None and current_user.role_code == ROLE_CLAIMANT
    display_status, status_message, action_required = derive_claimant_document_status(
        db, doc, doc.claim, claim_match_dict, can_delete=can_del
    )
    claim_match_obj: ClaimMatchResult | None = (
        None
        if (is_claimant or claim_match_dict is None)
        else ClaimMatchResult.model_validate(claim_match_dict)
    )
    return DocumentSummaryResponse(
        id=doc.id,
        claim_id=doc.claim_id,
        claim_number=doc.claim.claim_number if doc.claim else None,
        claim_status=doc.claim.status if doc.claim else None,
        uploaded_by_user_id=doc.uploaded_by_user_id,
        original_filename=doc.original_filename,
        file_extension=doc.file_extension,
        mime_type=doc.mime_type,
        file_size_bytes=doc.file_size_bytes,
        sha256_hash=doc.sha256_hash,
        declared_document_type_id=doc.declared_document_type_id,
        classified_document_type_id=doc.classified_document_type_id,
        document_type_name=doc_type.name if doc_type else "Unknown",
        ocr_status=doc.ocr_status,
        ocr_confidence=None if is_claimant else (latest_ocr.ocr_confidence if latest_ocr else None),
        classification_confidence=None if is_claimant else cls_conf,
        claim_match=claim_match_obj,
        display_status=display_status,
        status_message=status_message,
        action_required=action_required,
        can_delete=can_del,
        is_duplicate=doc.is_duplicate,
        duplicate_of_document_id=dup_ref_id,
        is_suspicious=doc.is_suspicious,
        uploaded_at=doc.uploaded_at,
    )


@router.get("/api/claim-types", response_model=list[ClaimTypeResponse])
def list_claim_types(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ClaimType]:
    return db.query(ClaimType).filter(ClaimType.is_active.is_(True)).order_by(ClaimType.id).all()


@router.get("/api/document-types", response_model=list[DocumentTypeResponse])
def list_document_types(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DocumentType]:
    return (
        db.query(DocumentType)
        .filter(DocumentType.is_active.is_(True))
        .order_by(DocumentType.id)
        .all()
    )


@router.get("/api/claims/review-queue", response_model=list[ClaimResponse])
def get_review_queue(
    priority: str | None = Query(default=None),
    current_user: User = Depends(require_staff),
    db: Session = Depends(get_db),
) -> list[ClaimResponse]:
    queue_statuses = ("SUBMITTED", "PENDING_DOCUMENTS", "UNDER_REVIEW", "ADDITIONAL_INFO_REQUIRED")
    query = (
        db.query(Claim)
        .options(
            joinedload(Claim.policy),
            joinedload(Claim.policyholder),
            joinedload(Claim.claim_type),
            joinedload(Claim.assigned_officer),
            joinedload(Claim.assigned_verifier),
            joinedload(Claim.recommended_by_user),
        )
        .filter(Claim.status.in_(queue_statuses))
    )
    if current_user.role_code not in ADMIN_ROLES:
        allowed_claim_ids = get_accessible_claim_ids(db, current_user)
        if not allowed_claim_ids:
            return []
        query = query.filter(Claim.id.in_(allowed_claim_ids))
    if priority and priority.upper() != "ALL":
        query = query.filter(Claim.priority == priority.upper())
    rows = query.order_by(Claim.has_suspicious_flags.desc(), Claim.submitted_at.asc().nullslast()).all()
    return [_serialize_claim(c) for c in rows]


@router.get("/api/claims", response_model=list[ClaimResponse])
def list_claims(
    claim_status: str | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ClaimResponse]:
    query = db.query(Claim).options(
        joinedload(Claim.policy),
        joinedload(Claim.policyholder),
        joinedload(Claim.claim_type),
        joinedload(Claim.assigned_officer),
        joinedload(Claim.assigned_verifier),
        joinedload(Claim.recommended_by_user),
    )
    if current_user.role_code not in ADMIN_ROLES:
        allowed_claim_ids = get_accessible_claim_ids(db, current_user)
        if not allowed_claim_ids:
            return []
        query = query.filter(Claim.id.in_(allowed_claim_ids))

    if claim_status and claim_status.upper() != "ALL":
        query = query.filter(Claim.status == claim_status.upper())

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(Claim.claim_number.ilike(pattern))

    is_claimant = current_user.role_code == ROLE_CLAIMANT
    rows = query.order_by(Claim.created_at.desc()).all()
    return [_serialize_claim(c, for_claimant=is_claimant) for c in rows]


@router.post("/api/claims", response_model=ClaimResponse, status_code=status.HTTP_201_CREATED)
def create_claim(
    payload: ClaimCreate,
    request: Request,
    current_user: User = Depends(require_claim_creator),
    db: Session = Depends(get_db),
) -> ClaimResponse:
    # Resolve policy_id from either policy_id or policy_number
    target_policy_id = payload.policy_id
    if target_policy_id is None:
        if not payload.policy_number:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide either policy_id or policy_number.",
            )
        policy_lookup = (
            db.query(Policy)
            .filter(func.lower(Policy.policy_number) == payload.policy_number.strip().lower())
            .first()
        )
        if policy_lookup is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
        target_policy_id = policy_lookup.id

    # Strict server-side ownership & nominee binding check
    policy, policyholder_id, nominee_id = resolve_claim_submission_ownership(
        db, current_user, target_policy_id, payload.nominee_id
    )

    if payload.claim_amount > policy.sum_assured:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Claim amount ({payload.claim_amount}) exceeds policy sum assured ({policy.sum_assured}).",
        )

    # Resolve claim type
    if payload.claim_type_id is not None:
        claim_type = db.query(ClaimType).filter(ClaimType.id == payload.claim_type_id).first()
    else:
        code = (payload.claim_type_code or "DEATH").strip().upper()
        claim_type = db.query(ClaimType).filter(ClaimType.code == code).first()
    if claim_type is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Claim type not found.")

    now = utc_now()
    initial_status = "SUBMITTED" if payload.submit_immediately else "DRAFT"
    claim = Claim(
        claim_number=generate_claim_number(db, now),
        policy_id=policy.id,
        policyholder_id=policyholder_id,
        claimant_user_id=current_user.id,
        nominee_id=nominee_id,
        claim_type_id=claim_type.id,
        incident_date=payload.incident_date,
        claim_amount=payload.claim_amount,
        description=payload.description,
        intake_notes=payload.intake_notes,
        status=initial_status,
        priority="NORMAL",
        submitted_at=now if payload.submit_immediately else None,
        created_at=now,
        updated_at=now,
    )
    db.add(claim)
    db.flush()

    compute_claim_completeness(db, claim)

    db.add(
        ClaimStatusHistory(
            claim_id=claim.id,
            changed_by_user_id=current_user.id,
            previous_status=None,
            new_status=initial_status,
            action="Claim submitted" if payload.submit_immediately else "Draft created",
            actor_role=current_user.role_code,
            remarks=payload.intake_notes,
            is_ai_note=False,
            created_at=now,
        )
    )
    record_audit_event(
        db,
        event_type="CLAIM_SUBMITTED" if payload.submit_immediately else "CLAIM_DRAFT_CREATED",
        target_type="claim",
        target_id=claim.id,
        actor=current_user,
        metadata={
            "claim_number": claim.claim_number,
            "policy_id": policy.id,
            "status": initial_status,
        },
        request=request,
    )
    db.commit()
    db.refresh(claim)
    return _serialize_claim(claim, for_claimant=(current_user.role_code == ROLE_CLAIMANT))


@router.get("/api/claims/{claim_identifier}", response_model=ClaimDetailResponse)
def get_claim_detail(
    claim_identifier: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ClaimDetailResponse:
    claim = get_claim_by_identifier(db, claim_identifier)
    ensure_claim_access(db, current_user, claim)
    is_claimant = current_user.role_code == ROLE_CLAIMANT

    docs = (
        db.query(Document)
        .options(
            joinedload(Document.claim),
            joinedload(Document.declared_document_type),
            joinedload(Document.classified_document_type),
            joinedload(Document.analysis),
        )
        .filter(Document.claim_id == claim.id)
        .order_by(Document.uploaded_at.desc())
        .all()
    )
    checks = (
        db.query(VerificationResult)
        .filter(VerificationResult.claim_id == claim.id)
        .order_by(VerificationResult.checked_at.desc(), VerificationResult.id.desc())
        .all()
    )
    history = (
        db.query(ClaimStatusHistory)
        .options(joinedload(ClaimStatusHistory.changed_by))
        .filter(ClaimStatusHistory.claim_id == claim.id)
        .order_by(ClaimStatusHistory.created_at.desc())
        .all()
    )

    allowed_claim_ids_set = (
        None
        if current_user.role_code in ADMIN_ROLES
        else set(get_accessible_claim_ids(db, current_user))
    )
    base = _serialize_claim(claim, for_claimant=is_claimant).model_dump()
    if is_claimant:
        visible_history = [
            h for h in history if h.action != "Recommendation submitted" and not h.is_ai_note
        ]
    else:
        visible_history = history

    return ClaimDetailResponse(
        **base,
        documents=[
            _serialize_doc_summary(
                db,
                d,
                allowed_claim_ids=allowed_claim_ids_set,
                current_user=current_user,
            )
            for d in docs
        ],
        verification_results=(
            []
            if is_claimant
            else [
                VerificationResultResponse.model_validate(
                    mask_verification_result_dict(
                        VerificationResultResponse.model_validate(v).model_dump()
                    )
                )
                for v in checks
            ]
        ),
        status_history=[
            ClaimStatusHistoryResponse(
                id=h.id,
                claim_id=h.claim_id,
                changed_by_user_id=None if is_claimant else h.changed_by_user_id,
                changed_by_name=(
                    ("Claims Team" if h.changed_by_user_id != current_user.id else (h.changed_by.full_name if h.changed_by else "You"))
                    if is_claimant
                    else (h.changed_by.full_name if h.changed_by else "System")
                ),
                previous_status=h.previous_status,
                new_status=h.new_status,
                action=h.action,
                actor_role=None if is_claimant else h.actor_role,
                remarks=None if (is_claimant and h.changed_by_user_id != current_user.id and h.new_status not in FINAL_DECISION_STATUSES) else h.remarks,
                is_ai_note=h.is_ai_note,
                created_at=h.created_at,
            )
            for h in visible_history
        ],
    )


def _assert_can_edit_draft(current_user: User, claim: Claim) -> None:
    if current_user.role_code in ADMIN_ROLES:
        return
    if current_user.role_code == ROLE_CLAIMANT and claim.claimant_user_id == current_user.id:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Only the claim owner or an administrator may edit or submit this draft claim.",
    )


@router.patch("/api/claims/{claim_identifier}", response_model=ClaimResponse)
def update_draft_claim(
    claim_identifier: str,
    payload: ClaimDraftUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ClaimResponse:
    claim = get_claim_by_identifier(db, claim_identifier)
    ensure_claim_access(db, current_user, claim)
    _assert_can_edit_draft(current_user, claim)
    if claim.status != "DRAFT":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only DRAFT claims can be edited directly.",
        )

    updates = payload.model_dump(exclude_unset=True)
    if "claim_amount" in updates and updates["claim_amount"] > claim.policy.sum_assured:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Claim amount exceeds policy sum assured.",
        )

    for key, value in updates.items():
        setattr(claim, key, value)
    claim.updated_at = utc_now()
    db.commit()
    db.refresh(claim)
    return _serialize_claim(claim, for_claimant=(current_user.role_code == ROLE_CLAIMANT))


@router.post("/api/claims/{claim_identifier}/submit", response_model=ClaimResponse)
def submit_draft_claim(
    claim_identifier: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ClaimResponse:
    claim = get_claim_by_identifier(db, claim_identifier)
    ensure_claim_access(db, current_user, claim)
    _assert_can_edit_draft(current_user, claim)
    if claim.status != "DRAFT":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Only DRAFT claims can be submitted (current status: {claim.status}).",
        )

    now = utc_now()
    prev = claim.status
    claim.status = "SUBMITTED"
    claim.submitted_at = now
    claim.updated_at = now
    compute_claim_completeness(db, claim)

    db.add(
        ClaimStatusHistory(
            claim_id=claim.id,
            changed_by_user_id=current_user.id,
            previous_status=prev,
            new_status="SUBMITTED",
            action="Claim submitted",
            actor_role=current_user.role_code,
            remarks="Draft claim submitted for review.",
            is_ai_note=False,
            created_at=now,
        )
    )
    record_audit_event(
        db,
        event_type="CLAIM_SUBMITTED",
        target_type="claim",
        target_id=claim.id,
        actor=current_user,
        metadata={"claim_number": claim.claim_number, "previous_status": prev, "new_status": "SUBMITTED"},
        request=request,
    )
    db.commit()
    db.refresh(claim)
    return _serialize_claim(claim, for_claimant=(current_user.role_code == ROLE_CLAIMANT))


@router.get("/api/claims/{claim_identifier}/completeness")
def get_claim_completeness(
    claim_identifier: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    claim = get_claim_by_identifier(db, claim_identifier)
    ensure_claim_access(db, current_user, claim)
    result = compute_claim_completeness(db, claim)
    db.commit()
    if current_user.role_code == ROLE_CLAIMANT:
        friendly_checklist = []
        for item in result.get("checklist", []):
            raw_note = str(item.get("notes") or "")
            if "OCR unreadable" in raw_note or "OCR failed" in raw_note:
                clean_note = "We could not read this document clearly. Please upload a clearer copy."
            elif "Duplicate upload flagged" in raw_note:
                clean_note = "This appears to be a duplicate file. Please check that you uploaded the right document."
            elif "Suspicious indicator flagged" in raw_note:
                clean_note = "This document needs review by our team."
            else:
                clean_note = raw_note
            friendly_checklist.append({**item, "notes": clean_note})
        result = {**result, "checklist": friendly_checklist}
    return result


@router.get(
    "/api/claims/{claim_identifier}/verification",
    response_model=list[VerificationResultResponse],
)
def get_claim_verification_results(
    claim_identifier: str,
    current_user: User = Depends(require_verification_role),
    db: Session = Depends(get_db),
) -> list[VerificationResultResponse]:
    claim = get_claim_by_identifier(db, claim_identifier)
    ensure_claim_access(db, current_user, claim)
    rows = (
        db.query(VerificationResult)
        .filter(VerificationResult.claim_id == claim.id)
        .order_by(VerificationResult.checked_at.desc(), VerificationResult.id.desc())
        .all()
    )
    return [
        VerificationResultResponse.model_validate(
            mask_verification_result_dict(
                VerificationResultResponse.model_validate(r).model_dump()
            )
        )
        for r in rows
    ]


@router.post("/api/claims/{claim_identifier}/recommend", response_model=ClaimResponse)
def submit_claim_recommendation(
    claim_identifier: str,
    payload: ClaimRecommendationRequest,
    request: Request,
    current_user: User = Depends(require_staff),
    db: Session = Depends(get_db),
) -> ClaimResponse:
    """
    Submit a CLAIMS_OFFICER (or ADMIN/SUPER_ADMIN) recommendation on an assigned claim.

    Never approves, rejects, or settles a claim. Final decisions remain strictly
    with SUPER_ADMIN and ADMIN.
    """
    if current_user.role_code not in (ROLE_CLAIMS_OFFICER, *ADMIN_ROLES):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only assigned CLAIMS_OFFICER or administrators may submit claim recommendations.",
        )

    claim = get_claim_by_identifier(db, claim_identifier)
    ensure_claim_access(db, current_user, claim)

    if claim.status in FINAL_DECISION_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot submit a recommendation for a finalized claim ({claim.status}).",
        )
    if claim.status == "DRAFT":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot submit a recommendation for a DRAFT claim.",
        )

    now = utc_now()
    action_code = payload.recommended_action.upper()
    claim.recommended_action = action_code
    claim.recommended_by_user_id = current_user.id
    claim.recommended_at = now
    claim.recommendation_remarks = (payload.remarks or "").strip() or None
    claim.reviewed_at = now
    claim.updated_at = now

    db.add(
        ClaimStatusHistory(
            claim_id=claim.id,
            changed_by_user_id=current_user.id,
            previous_status=claim.status,
            new_status=claim.status,
            action="Recommendation submitted",
            actor_role=current_user.role_code,
            remarks=f"Recommended: {action_code}" + (f" — {claim.recommendation_remarks}" if claim.recommendation_remarks else ""),
            is_ai_note=False,
            created_at=now,
        )
    )
    record_audit_event(
        db,
        event_type="CLAIM_RECOMMENDATION_SUBMITTED",
        target_type="claim",
        target_id=claim.id,
        actor=current_user,
        metadata={
            "claim_number": claim.claim_number,
            "recommended_action": action_code,
            "claim_status": claim.status,
        },
        request=request,
    )
    db.commit()
    db.refresh(claim)
    return _serialize_claim(claim)


@router.patch("/api/claims/{claim_identifier}/status", response_model=ClaimResponse)
def update_claim_status(
    claim_identifier: str,
    payload: ClaimStatusUpdateRequest,
    request: Request,
    current_user: User = Depends(require_staff),
    db: Session = Depends(get_db),
) -> ClaimResponse:
    # Verifiers cannot modify claim status directly; they submit verification results.
    if current_user.role_code == ROLE_VERIFIER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verifiers cannot change claim status. Submit verification results instead.",
        )

    claim = get_claim_by_identifier(db, claim_identifier)
    ensure_claim_access(db, current_user, claim)
    new_status = payload.status.upper()

    # Final human decisions require SUPER_ADMIN or ADMIN ONLY (never CLAIMS_OFFICER / VERIFIER / AI)
    if new_status in FINAL_DECISION_STATUSES and current_user.role_code not in DECISION_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Only {', '.join(DECISION_ROLES)} may make final claim decisions "
                f"(APPROVED, REJECTED, SETTLED). Claims Officers may submit recommendations."
            ),
        )

    prev_status = claim.status
    if new_status != prev_status:
        allowed_next = ALLOWED_STATUS_TRANSITIONS.get(prev_status, set())
        if new_status not in allowed_next:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid status transition from '{prev_status}' to '{new_status}'.",
            )

    now = utc_now()
    claim.status = new_status
    claim.reviewed_at = now
    claim.updated_at = now
    if claim.submitted_at is None:
        claim.submitted_at = now
    if payload.remarks:
        claim.admin_remarks = payload.remarks

    if new_status in FINAL_DECISION_STATUSES:
        claim.decided_by_user_id = current_user.id
        claim.decided_at = now
        claim.decision_reason = payload.decision_reason or payload.remarks

    db.add(
        ClaimStatusHistory(
            claim_id=claim.id,
            changed_by_user_id=current_user.id,
            previous_status=prev_status,
            new_status=new_status,
            action=f"Status changed to {new_status}",
            actor_role=current_user.role_code,
            remarks=payload.remarks or payload.decision_reason,
            is_ai_note=False,
            created_at=now,
        )
    )
    record_audit_event(
        db,
        event_type="CLAIM_DECISION_MADE" if new_status in FINAL_DECISION_STATUSES else "CLAIM_STATUS_UPDATED",
        target_type="claim",
        target_id=claim.id,
        actor=current_user,
        metadata={
            "claim_number": claim.claim_number,
            "previous_status": prev_status,
            "new_status": new_status,
            "is_final_decision": new_status in FINAL_DECISION_STATUSES,
        },
        request=request,
    )
    db.commit()
    db.refresh(claim)
    return _serialize_claim(claim)
