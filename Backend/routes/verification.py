"""
AI-assisted verification routes (decision-support only).

Security rules:
- Every verification endpoint enforces BOTH role permission AND claim assignment/ownership.
- Never automatically approves or rejects any claim.
- Verifier review records reviewer identity, timestamp, notes, and an AuditLog entry.
- Automated re-runs preserve previously human-reviewed verification checks.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import get_db
from models import Claim, User, VerificationResult, utc_now
from schemas import VerificationResultResponse, VerificationReviewRequest
from services.audit import record_audit_event
from services.firebase_auth import (
    ensure_claim_access,
    require_verification_role,
)
from services.verification import run_claim_verification
from utils.helpers import get_claim_by_identifier
from utils.pii import mask_aadhaar_numbers, mask_verification_result_dict

router = APIRouter(prefix="/api/verification", tags=["Verification"])

FINAL_DECISION_STATUSES = {"APPROVED", "REJECTED", "SETTLED"}


class VerificationRunRequest(BaseModel):
    claim_id: str | int


@router.post("/run")
def run_verification(
    payload: VerificationRunRequest,
    request: Request,
    current_user: User = Depends(require_verification_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    claim = get_claim_by_identifier(db, payload.claim_id)
    ensure_claim_access(db, current_user, claim)
    if claim.status in FINAL_DECISION_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot re-run verification on finalized claim ({claim.status}).",
        )
    summary = run_claim_verification(
        db,
        claim,
        triggered_by_user_id=current_user.id,
        triggered_by_role=current_user.role_code,
        preserve_reviewed=True,
    )
    record_audit_event(
        db,
        event_type="VERIFICATION_RUN",
        target_type="claim",
        target_id=claim.id,
        actor=current_user,
        metadata={
            "claim_number": claim.claim_number,
            "checks_count": summary["checks_count"],
            "has_suspicious_flags": summary["has_suspicious_flags"],
        },
        request=request,
    )
    db.commit()
    rows = (
        db.query(VerificationResult)
        .filter(VerificationResult.claim_id == claim.id)
        .order_by(VerificationResult.id.asc())
        .all()
    )
    return {
        **summary,
        "results": [
            mask_verification_result_dict(
                VerificationResultResponse.model_validate(r).model_dump()
            )
            for r in rows
        ],
    }


@router.get("/{claim_identifier}", response_model=list[VerificationResultResponse])
def get_verification_results(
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


@router.patch("/results/{result_id}/review", response_model=VerificationResultResponse)
def mark_verification_result_reviewed(
    result_id: int,
    request: Request,
    payload: VerificationReviewRequest | None = None,
    current_user: User = Depends(require_verification_role),
    db: Session = Depends(get_db),
) -> VerificationResultResponse:
    row = db.query(VerificationResult).filter(VerificationResult.id == result_id).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Verification result not found.",
        )
    claim = db.query(Claim).filter(Claim.id == row.claim_id).first()
    if claim is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Parent claim not found.",
        )
    ensure_claim_access(db, current_user, claim)

    now = utc_now()
    row.is_human_reviewed = True
    row.reviewed_by_user_id = current_user.id
    row.reviewed_at = now
    if payload and payload.reviewer_notes is not None:
        cleaned_notes = payload.reviewer_notes.strip()
        row.reviewer_notes = mask_aadhaar_numbers(cleaned_notes) if cleaned_notes else None

    record_audit_event(
        db,
        event_type="VERIFICATION_RESULT_REVIEWED",
        target_type="verification_result",
        target_id=row.id,
        actor=current_user,
        metadata={
            "claim_id": claim.id,
            "claim_number": claim.claim_number,
            "check_name": row.check_name,
            "verification_status": row.verification_status,
        },
        request=request,
    )
    db.commit()
    db.refresh(row)
    return VerificationResultResponse.model_validate(
        mask_verification_result_dict(
            VerificationResultResponse.model_validate(row).model_dump()
        )
    )
