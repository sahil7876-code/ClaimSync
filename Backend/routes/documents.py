"""
Secure document upload, listing, inspection, download, and OCR re-run routes.

Security rules:
- Every endpoint verifies authentication, role permission, AND claim ownership/assignment.
- Only ADMIN/SUPER_ADMIN see all documents; CLAIMS_OFFICER, VERIFIER, and CLAIMANT
  see strictly documents belonging to their accessible/assigned claims.
- VERIFIER may inspect, download, and re-run OCR on assigned claims, NOT upload new files.
- Duplicate uploads are ACCEPTED (never silently dropped) using UUID stored filenames,
  flagged for human review, and masked for claimants when referencing another user's claim.
- Claimant uploads do not wipe human-reviewed verification checks.
- All uploads, downloads, and OCR re-runs are recorded in append-only audit_logs.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session, joinedload

from database import get_db
from models import (
    Claim,
    ClaimStatusHistory,
    Document,
    DocumentAnalysis,
    DocumentType,
    ExtractedField,
    OcrResult,
    User,
    VerificationResult,
    utc_now,
)
from schemas import ClaimMatchResult, DocumentSummaryResponse, VerificationResultResponse
from services.audit import record_audit_event
from services.firebase_auth import (
    ADMIN_ROLES,
    ROLE_CLAIMANT,
    ROLE_VERIFIER,
    STAFF_ROLES,
    ensure_claim_access,
    get_current_user,
    require_verification_role,
)
from services.ocr import extract_text_from_document, save_ocr_result_atomic
from services.verification import (
    analyze_document_and_extract_fields,
    compute_claim_match_for_document,
    run_claim_verification,
)
from utils.file_handler import get_upload_dir, resolve_stored_file_path, save_validated_upload
from utils.helpers import (
    compute_claim_completeness,
    get_accessible_claim_ids,
    get_claim_by_identifier,
)
from utils.pii import mask_aadhaar_numbers, mask_id_number_field

router = APIRouter(prefix="/api/documents", tags=["Documents"])

FINAL_DECISION_STATUSES = {"APPROVED", "REJECTED", "SETTLED"}
CLAIMANT_EDITABLE_CLAIM_STATUSES = {
    "DRAFT",
    "SUBMITTED",
    "PENDING_DOCUMENTS",
    "ADDITIONAL_INFO_REQUIRED",
}


def _check_document_delete_eligibility(
    db: Session,
    doc: Document,
    claim: Claim,
    current_user: User,
    *,
    raise_on_deny: bool = False,
) -> bool:
    """
    Determine whether `current_user` may delete/replace `doc` on `claim`.

    Rules:
    - VERIFIER: never permitted.
    - Finalized claims (APPROVED, REJECTED, SETTLED): protected for non-admins.
    - CLAIMANT:
        * Must be eligible for claim access (checked prior).
        * May delete/replace ONLY documents they uploaded themselves.
        * Claim must be in an editable pre-review status (DRAFT, SUBMITTED,
          PENDING_DOCUMENTS, ADDITIONAL_INFO_REQUIRED).
        * Blocked once any linked verification check is human-reviewed.
    """
    role = current_user.role_code
    if role == ROLE_VERIFIER:
        if raise_on_deny:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Verifiers may inspect and verify documents but cannot delete or replace them.",
            )
        return False

    if claim.status in FINAL_DECISION_STATUSES and role not in ADMIN_ROLES:
        if raise_on_deny:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Cannot modify documents on a finalized claim ({claim.status}).",
            )
        return False

    if role == ROLE_CLAIMANT:
        if doc.uploaded_by_user_id != current_user.id:
            if raise_on_deny:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="You can only delete or replace documents that you uploaded yourself.",
                )
            return False
        if claim.status not in CLAIMANT_EDITABLE_CLAIM_STATUSES:
            if raise_on_deny:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"Documents cannot be deleted or replaced while the claim is in "
                        f"'{claim.status}' status. Contact an administrator."
                    ),
                )
            return False
        has_doc_reviewed = (
            db.query(VerificationResult.id)
            .filter(
                VerificationResult.document_id == doc.id,
                VerificationResult.is_human_reviewed.is_(True),
            )
            .first()
            is not None
        )
        if has_doc_reviewed:
            if raise_on_deny:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "This document has already been reviewed by staff and cannot be "
                        "deleted or replaced. Contact an administrator."
                    ),
                )
            return False
    return True


def _cleanup_document_records(db: Session, doc: Document) -> dict[str, int]:
    """
    Remove dependent OCR, extracted field, analysis, and unreviewed verification
    rows for `doc` without orphaning sibling pointers or deleting human reviews.
    """
    # Null out cross-document duplicate/match pointers before deletion
    db.query(Document).filter(Document.duplicate_of_document_id == doc.id).update(
        {Document.duplicate_of_document_id: None}, synchronize_session=False
    )
    db.query(DocumentAnalysis).filter(DocumentAnalysis.matched_document_id == doc.id).update(
        {DocumentAnalysis.matched_document_id: None}, synchronize_session=False
    )

    ocr_ids = [
        r[0]
        for r in db.query(OcrResult.id).filter(OcrResult.document_id == doc.id).all()
    ]
    extracted_count = 0
    if ocr_ids:
        extracted_count = (
            db.query(ExtractedField)
            .filter(ExtractedField.ocr_result_id.in_(ocr_ids))
            .delete(synchronize_session=False)
            or 0
        )
    ocr_count = (
        db.query(OcrResult)
        .filter(OcrResult.document_id == doc.id)
        .delete(synchronize_session=False)
        or 0
    )
    db.query(DocumentAnalysis).filter(DocumentAnalysis.document_id == doc.id).delete(
        synchronize_session=False
    )
    db.query(VerificationResult).filter(
        VerificationResult.document_id == doc.id,
        VerificationResult.is_human_reviewed.is_(False),
    ).delete(synchronize_session=False)
    # Preserve any human-reviewed verification rows (e.g., admin delete) by unlinking document_id
    db.query(VerificationResult).filter(
        VerificationResult.document_id == doc.id,
        VerificationResult.is_human_reviewed.is_(True),
    ).update({VerificationResult.document_id: None}, synchronize_session=False)
    db.delete(doc)
    return {"ocr_runs_count": int(ocr_count), "extracted_fields_count": int(extracted_count)}


def _remove_stored_file_safe(file_path: str | None) -> None:
    if not file_path:
        return
    try:
        resolved = resolve_stored_file_path(file_path)
        upload_root = get_upload_dir()
        if upload_root in resolved.parents and resolved.is_file():
            resolved.unlink(missing_ok=True)
    except Exception:
        # Never crash after successful DB commit; audit trail preserves full history
        pass


def derive_claimant_document_status(
    db: Session,
    doc: Document,
    claim: Claim | None,
    claim_match_dict: dict[str, Any] | None,
    *,
    can_delete: bool = False,
) -> tuple[str, str, bool]:
    """
    Map real backend document/verification state into plain-language claimant status.

    Returns (display_status, status_message, action_required).
    Never exposes OCR/ML/match percentages or internal reviewer terminology.
    Never fabricates 'Accepted' without real human review or approved/settled claim state.
    """
    if claim is not None and claim.status == "REJECTED":
        return (
            "Rejected",
            "This claim was not approved. Please check your claim details for more information.",
            False,
        )

    match_status = (claim_match_dict or {}).get("match_status")
    if match_status == "MISMATCH":
        if can_delete:
            return (
                "Needs Attention",
                "Document information does not match this claim. Please check the document details and upload the correct document.",
                True,
            )
        return (
            "Needs Attention",
            "Document information does not match this claim. Our team is reviewing it.",
            False,
        )

    if doc.ocr_status in ("FAILED", "UNREADABLE"):
        if can_delete:
            return (
                "Needs Attention",
                "We could not read this document clearly. Please upload a clearer copy.",
                True,
            )
        return (
            "Needs Attention",
            "We could not read this document clearly. Our team will review it manually.",
            False,
        )

    if doc.is_duplicate:
        if can_delete:
            return (
                "Needs Attention",
                "This appears to be a duplicate file. Please check that you uploaded the right document.",
                True,
            )
        return (
            "Under Review",
            "Your document has been received and is being reviewed by our team.",
            False,
        )

    if doc.ocr_status == "PENDING":
        return (
            "Processing",
            "Your document has been uploaded and is being processed.",
            False,
        )

    doc_reviewed_checks = (
        db.query(VerificationResult)
        .filter(
            VerificationResult.document_id == doc.id,
            VerificationResult.is_human_reviewed.is_(True),
        )
        .all()
    )
    if doc_reviewed_checks:
        if any(
            v.verification_status in ("MISMATCH", "MISSING", "DUPLICATE", "UNREADABLE")
            for v in doc_reviewed_checks
        ):
            return (
                "Needs Attention",
                (
                    "Please check this document and upload a corrected copy if needed."
                    if can_delete
                    else "Our team has flagged this document for additional review."
                ),
                can_delete,
            )
        if all(v.verification_status == "MATCH" for v in doc_reviewed_checks):
            return ("Accepted", "This document has been accepted.", False)

    if claim is not None and claim.status in ("APPROVED", "SETTLED"):
        return ("Accepted", "This document has been accepted with your approved claim.", False)

    if doc.is_suspicious:
        return (
            "Needs Attention",
            (
                "This document needs attention. Please check that you uploaded the correct document."
                if can_delete
                else "Our team is reviewing this document."
            ),
            can_delete,
        )

    return (
        "Under Review",
        "Your document has been received and is under review.",
        False,
    )


def _serialize_doc(
    db: Session,
    doc: Document,
    *,
    allowed_claim_ids: set[int] | None = None,
    current_user: User | None = None,
    include_claim_match: bool = True,
    claim: Claim | None = None,
) -> DocumentSummaryResponse:
    latest_ocr = (
        db.query(OcrResult)
        .filter(OcrResult.document_id == doc.id, OcrResult.is_latest.is_(True))
        .first()
    )
    claim_obj = claim if claim is not None else doc.claim
    doc_type = doc.classified_document_type or doc.declared_document_type
    cls_conf = doc.analysis.classification_confidence if doc.analysis else None
    dup_ref_id = doc.duplicate_of_document_id
    # Never leak another claimant's document ID through duplicate_of_document_id
    if dup_ref_id is not None and allowed_claim_ids is not None:
        ref_claim_id = (
            db.query(Document.claim_id).filter(Document.id == dup_ref_id).scalar()
        )
        if ref_claim_id not in allowed_claim_ids:
            dup_ref_id = None
    can_del = False
    claim_status_val = claim_obj.status if claim_obj else None
    if current_user is not None and claim_obj is not None:
        can_del = _check_document_delete_eligibility(
            db, doc, claim_obj, current_user, raise_on_deny=False
        )
    claim_match_dict: dict[str, Any] | None = None
    if include_claim_match and latest_ocr is not None:
        claim_match_dict = compute_claim_match_for_document(db, doc, claim=claim_obj)
    is_claimant = current_user is not None and current_user.role_code == ROLE_CLAIMANT
    display_status, status_message, action_required = derive_claimant_document_status(
        db, doc, claim_obj, claim_match_dict, can_delete=can_del
    )
    claim_match_obj: ClaimMatchResult | None = (
        None
        if (is_claimant or claim_match_dict is None)
        else ClaimMatchResult.model_validate(claim_match_dict)
    )
    return DocumentSummaryResponse(
        id=doc.id,
        claim_id=doc.claim_id,
        claim_number=claim_obj.claim_number if claim_obj else None,
        claim_status=claim_status_val,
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


@router.get("", response_model=list[DocumentSummaryResponse])
def list_documents(
    claim_id: str | None = Query(default=None),
    doc_type: str | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DocumentSummaryResponse]:
    query = db.query(Document).options(
        joinedload(Document.claim),
        joinedload(Document.declared_document_type),
        joinedload(Document.classified_document_type),
        joinedload(Document.analysis),
    )

    if claim_id and claim_id.strip():
        claim = get_claim_by_identifier(db, claim_id.strip())
        ensure_claim_access(db, current_user, claim)
        query = query.filter(Document.claim_id == claim.id)

    allowed_claim_ids_set: set[int] | None = None
    if current_user.role_code not in ADMIN_ROLES:
        allowed_claim_ids = get_accessible_claim_ids(db, current_user)
        if not allowed_claim_ids:
            return []
        allowed_claim_ids_set = set(allowed_claim_ids)
        query = query.filter(Document.claim_id.in_(allowed_claim_ids))

    docs = query.order_by(Document.uploaded_at.desc()).all()
    results = [
        _serialize_doc(
            db,
            d,
            allowed_claim_ids=allowed_claim_ids_set,
            current_user=current_user,
        )
        for d in docs
    ]
    if doc_type and doc_type.strip().lower() not in ("all", "all document types"):
        target = doc_type.strip().lower()
        results = [r for r in results if (r.document_type_name or "").lower() == target]
    return results


@router.post("/upload", status_code=status.HTTP_201_CREATED)
def upload_document(
    request: Request,
    claim_id: str = Form(...),
    file: UploadFile = File(...),
    document_type_id: int | None = Form(default=None),
    document_type_code: str | None = Form(default=None),
    run_ocr: bool = Form(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if current_user.role_code == ROLE_VERIFIER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verifiers may inspect and verify documents but cannot upload claim documents.",
        )

    claim = get_claim_by_identifier(db, claim_id)
    ensure_claim_access(db, current_user, claim)

    if claim.status in FINAL_DECISION_STATUSES and current_user.role_code not in ADMIN_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot upload documents to a finalized claim ({claim.status}).",
        )

    declared_type: DocumentType | None = None
    if document_type_id is not None:
        declared_type = db.query(DocumentType).filter(DocumentType.id == document_type_id).first()
    elif document_type_code and document_type_code.strip():
        declared_type = (
            db.query(DocumentType)
            .filter(DocumentType.code == document_type_code.strip().upper())
            .first()
        )

    saved = save_validated_upload(file, db=db)

    # Check exact SHA-256 duplicate (accept & flag!).
    # Non-admin duplicate check is scoped strictly to accessible claims to avoid cross-user probing.
    dup_query = db.query(Document).filter(Document.sha256_hash == saved.sha256_hash)
    if current_user.role_code not in ADMIN_ROLES:
        allowed_claim_ids = get_accessible_claim_ids(db, current_user)
        dup_query = dup_query.filter(Document.claim_id.in_(allowed_claim_ids))
    existing_dup = dup_query.order_by(Document.uploaded_at.asc()).first()

    now = utc_now()
    doc = Document(
        claim_id=claim.id,
        uploaded_by_user_id=current_user.id,
        declared_document_type_id=declared_type.id if declared_type else None,
        original_filename=saved.original_filename,
        stored_filename=saved.stored_filename,
        file_path=saved.file_path,
        file_extension=saved.file_extension,
        mime_type=saved.mime_type,
        file_size_bytes=saved.file_size_bytes,
        sha256_hash=saved.sha256_hash,
        is_duplicate=existing_dup is not None,
        duplicate_of_document_id=existing_dup.id if existing_dup else None,
        is_suspicious=existing_dup is not None,
        ocr_status="PENDING",
        uploaded_at=now,
        updated_at=now,
    )
    db.add(doc)
    db.flush()
    record_audit_event(
        db,
        event_type="DOCUMENT_UPLOADED",
        target_type="document",
        target_id=doc.id,
        actor=current_user,
        metadata={
            "claim_id": claim.id,
            "claim_number": claim.claim_number,
            "original_filename": doc.original_filename,
            "is_duplicate": doc.is_duplicate,
        },
        request=request,
    )
    db.commit()
    db.refresh(doc)

    latest_ocr: OcrResult | None = None
    if run_ocr:
        ocr_out = extract_text_from_document(doc.file_path, doc.file_extension)
        latest_ocr = save_ocr_result_atomic(db, doc.id, ocr_out)

    analysis, extracted_dict = analyze_document_and_extract_fields(db, doc, latest_ocr)
    completeness = compute_claim_completeness(db, claim)
    db.commit()
    db.refresh(doc)

    is_staff = current_user.role_code in STAFF_ROLES
    has_reviewed_checks = (
        db.query(VerificationResult.id)
        .filter(
            VerificationResult.claim_id == claim.id,
            VerificationResult.is_human_reviewed.is_(True),
        )
        .first()
        is not None
    )

    if not is_staff and has_reviewed_checks:
        verification_summary = {
            "checks_count": 0,
            "has_suspicious_flags": bool(claim.has_suspicious_flags),
            "completeness": completeness,
            "note": "Document uploaded; existing human-reviewed verification checks were preserved.",
        }
    else:
        verification_summary = run_claim_verification(
            db,
            claim,
            triggered_by_user_id=current_user.id,
            triggered_by_role=current_user.role_code,
            preserve_reviewed=True,
        )
    db.refresh(doc)

    claim_match = compute_claim_match_for_document(
        db, doc, claim=claim, extracted_map=extracted_dict
    )
    serialized_doc = _serialize_doc(
        db,
        doc,
        allowed_claim_ids=(
            None
            if current_user.role_code in ADMIN_ROLES
            else set(get_accessible_claim_ids(db, current_user))
        ),
        current_user=current_user,
        claim=claim,
    )
    if not is_staff:
        # Claimants receive plain-language status & guidance only —
        # never OCR/ML/match scores, internal flags, or extraction history.
        return {
            "document": serialized_doc.model_dump(),
            "upload_status": "UPLOADED",
            "display_status": serialized_doc.display_status,
            "status_message": serialized_doc.status_message,
            "action_required": serialized_doc.action_required,
            "is_duplicate": doc.is_duplicate,
            "completeness_score": completeness["score"],
            "ocr_confidence": None,
            "classification_confidence": None,
            "claim_match": None,
            "suspicious_flags": [],
            "missing_required_fields": [],
            "verification_summary": {
                "completeness": verification_summary["completeness"],
                "note": serialized_doc.status_message,
            },
        }

    base_response: dict[str, Any] = {
        "document": serialized_doc.model_dump(),
        "upload_status": "UPLOADED",
        "ocr_status": doc.ocr_status,
        "ocr_confidence": float(latest_ocr.ocr_confidence) if (latest_ocr and latest_ocr.ocr_confidence is not None) else None,
        "ocr_error": latest_ocr.error_message if latest_ocr else None,
        "classification_confidence": float(analysis.classification_confidence) if analysis.classification_confidence is not None else None,
        "claim_match": claim_match,
        "display_status": serialized_doc.display_status,
        "status_message": serialized_doc.status_message,
        "action_required": serialized_doc.action_required,
        "is_duplicate": doc.is_duplicate,
        "is_suspicious": doc.is_suspicious,
        "suspicious_flags": analysis.suspicious_flags or [],
        "missing_required_fields": analysis.missing_required_fields or [],
        "completeness_score": completeness["score"],
        "verification_summary": {
            "checks_count": verification_summary["checks_count"],
            "has_suspicious_flags": verification_summary["has_suspicious_flags"],
            "completeness": verification_summary["completeness"],
            "note": verification_summary["note"],
        },
    }

    detail_payload = _build_document_detail_payload(db, doc, current_user)
    safe_extracted_map = {
        k: (mask_id_number_field(v) if k == "id_number" else mask_aadhaar_numbers(v) if isinstance(v, str) else v)
        for k, v in extracted_dict.items()
    }
    return {
        **detail_payload,
        **base_response,
        "extracted_fields_map": safe_extracted_map,
    }


def _mask_verification_payload(item: dict[str, Any]) -> dict[str, Any]:
    """Defense-in-depth masking for legacy verification payloads without mutating DB."""
    masked = dict(item)
    for key in ("expected_value", "extracted_value", "explanation", "reviewer_notes"):
        if isinstance(masked.get(key), str):
            masked[key] = mask_aadhaar_numbers(masked[key])
    return masked


def _mask_extracted_field_value(field_name: str, value: str | None) -> str | None:
    if value is None:
        return None
    if field_name == "id_number":
        return mask_id_number_field(value)
    return mask_aadhaar_numbers(value)


def _build_document_detail_payload(
    db: Session,
    doc: Document,
    current_user: User,
) -> dict[str, Any]:
    ocr_history = (
        db.query(OcrResult)
        .filter(OcrResult.document_id == doc.id)
        .order_by(OcrResult.processed_at.desc(), OcrResult.id.desc())
        .all()
    )
    latest_ocr = next((o for o in ocr_history if o.is_latest), None)
    fields = (
        db.query(ExtractedField)
        .filter(ExtractedField.ocr_result_id == latest_ocr.id)
        .all()
        if latest_ocr
        else []
    )
    vr_rows = (
        db.query(VerificationResult)
        .filter(
            VerificationResult.claim_id == doc.claim_id,
            (VerificationResult.document_id == doc.id)
            | (VerificationResult.document_id.is_(None)),
        )
        .order_by(VerificationResult.checked_at.desc(), VerificationResult.id.asc())
        .all()
    )
    allowed_claim_ids_set = (
        None
        if current_user.role_code in ADMIN_ROLES
        else set(get_accessible_claim_ids(db, current_user))
    )
    matched_doc_id = doc.analysis.matched_document_id if doc.analysis else None
    if matched_doc_id is not None and allowed_claim_ids_set is not None:
        ref_claim_id = (
            db.query(Document.claim_id).filter(Document.id == matched_doc_id).scalar()
        )
        if ref_claim_id not in allowed_claim_ids_set:
            matched_doc_id = None
    claim_match = compute_claim_match_for_document(db, doc, claim=doc.claim)
    return {
        "document": _serialize_doc(
            db,
            doc,
            allowed_claim_ids=allowed_claim_ids_set,
            current_user=current_user,
        ).model_dump(),
        "claim_match": claim_match,
        "latest_ocr": (
            {
                "id": latest_ocr.id,
                "engine_name": latest_ocr.engine_name,
                "ocr_status": latest_ocr.ocr_status,
                "ocr_confidence": float(latest_ocr.ocr_confidence) if latest_ocr.ocr_confidence is not None else None,
                "page_count": latest_ocr.page_count,
                "raw_text": mask_aadhaar_numbers(latest_ocr.raw_text) if latest_ocr.raw_text is not None else None,
                "cleaned_text": mask_aadhaar_numbers(latest_ocr.cleaned_text) if latest_ocr.cleaned_text is not None else None,
                "error_message": mask_aadhaar_numbers(latest_ocr.error_message) if latest_ocr.error_message is not None else None,
                "processed_at": latest_ocr.processed_at,
            }
            if latest_ocr
            else None
        ),
        "ocr_runs_count": len(ocr_history),
        "ocr_history": [
            {
                "id": o.id,
                "engine_name": o.engine_name,
                "ocr_status": o.ocr_status,
                "ocr_confidence": float(o.ocr_confidence) if o.ocr_confidence is not None else None,
                "page_count": o.page_count,
                "is_latest": o.is_latest,
                "error_message": mask_aadhaar_numbers(o.error_message) if o.error_message is not None else None,
                "processed_at": o.processed_at,
            }
            for o in ocr_history
        ],
        "extracted_fields": [
            {
                "field_name": f.field_name,
                "field_value": _mask_extracted_field_value(f.field_name, f.field_value),
                "normalized_value": _mask_extracted_field_value(f.field_name, f.normalized_value),
                "is_missing": f.is_missing,
                "is_unreadable": f.is_unreadable,
            }
            for f in fields
        ],
        "verification_results": [
            _mask_verification_payload(VerificationResultResponse.model_validate(v).model_dump())
            for v in vr_rows
        ],
        "analysis": (
            {
                "analysis_status": doc.analysis.analysis_status,
                "classification_method": doc.analysis.classification_method,
                "classification_confidence": float(doc.analysis.classification_confidence) if doc.analysis.classification_confidence is not None else None,
                "ocr_confidence": float(doc.analysis.ocr_confidence) if doc.analysis.ocr_confidence is not None else None,
                "similarity_score": float(doc.analysis.similarity_score) if doc.analysis.similarity_score is not None else None,
                "is_exact_duplicate": doc.analysis.is_exact_duplicate,
                "is_near_duplicate": doc.analysis.is_near_duplicate,
                "matched_document_id": matched_doc_id,
                "is_suspicious": doc.analysis.is_suspicious,
                "suspicious_flags": doc.analysis.suspicious_flags or [],
                "missing_required_fields": doc.analysis.missing_required_fields or [],
                "summary": doc.analysis.summary,
            }
            if doc.analysis
            else None
        ),
    }


@router.get("/{document_id}")
def get_document_detail(
    document_id: int,
    current_user: User = Depends(require_verification_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """OCR text, extraction, and verification inspection endpoint (assigned staff & admins only)."""
    doc = (
        db.query(Document)
        .options(
            joinedload(Document.claim),
            joinedload(Document.declared_document_type),
            joinedload(Document.classified_document_type),
            joinedload(Document.analysis),
        )
        .filter(Document.id == document_id)
        .first()
    )
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    if doc.claim is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent claim not found.")
    ensure_claim_access(db, current_user, doc.claim)
    return _build_document_detail_payload(db, doc, current_user)


@router.get("/{document_id}/download")
def download_document(
    document_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Securely download an uploaded claim document after ownership/assignment/RBAC check."""
    doc = (
        db.query(Document)
        .options(joinedload(Document.claim))
        .filter(Document.id == document_id)
        .first()
    )
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    ensure_claim_access(db, current_user, doc.claim)

    resolved = resolve_stored_file_path(doc.file_path)
    upload_root = get_upload_dir()
    if upload_root not in resolved.parents or not resolved.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored document file is unavailable.",
        )

    record_audit_event(
        db,
        event_type="DOCUMENT_DOWNLOADED",
        target_type="document",
        target_id=doc.id,
        actor=current_user,
        metadata={
            "claim_id": doc.claim_id,
            "claim_number": doc.claim.claim_number if doc.claim else None,
            "original_filename": doc.original_filename,
        },
        request=request,
    )
    db.commit()

    return FileResponse(
        path=str(resolved),
        media_type=doc.mime_type or "application/octet-stream",
        filename=doc.original_filename,
        headers={"X-Content-Type-Options": "nosniff"},
    )


@router.post("/{document_id}/ocr")
def rerun_document_ocr(
    document_id: int,
    request: Request,
    current_user: User = Depends(require_verification_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    doc = db.query(Document).filter(Document.id == document_id).first()
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    claim = db.query(Claim).filter(Claim.id == doc.claim_id).first()
    if claim is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent claim not found.")
    ensure_claim_access(db, current_user, claim)

    ocr_out = extract_text_from_document(doc.file_path, doc.file_extension)
    new_ocr = save_ocr_result_atomic(db, doc.id, ocr_out)
    analysis, extracted = analyze_document_and_extract_fields(db, doc, new_ocr)
    record_audit_event(
        db,
        event_type="DOCUMENT_OCR_RERUN",
        target_type="document",
        target_id=doc.id,
        actor=current_user,
        metadata={
            "claim_id": claim.id,
            "claim_number": claim.claim_number,
            "ocr_status": new_ocr.ocr_status,
        },
        request=request,
    )
    db.commit()

    safe_extracted = {
        k: (mask_id_number_field(v) if k == "id_number" else mask_aadhaar_numbers(v) if isinstance(v, str) else v)
        for k, v in extracted.items()
    }
    claim_match = compute_claim_match_for_document(
        db, doc, claim=claim, extracted_map=extracted
    )
    return {
        "document_id": doc.id,
        "ocr_result_id": new_ocr.id,
        "ocr_status": new_ocr.ocr_status,
        "ocr_confidence": float(new_ocr.ocr_confidence) if new_ocr.ocr_confidence is not None else None,
        "classification_confidence": float(analysis.classification_confidence) if analysis.classification_confidence is not None else None,
        "claim_match": claim_match,
        "error_message": mask_aadhaar_numbers(new_ocr.error_message) if new_ocr.error_message is not None else None,
        "extracted_fields": safe_extracted,
    }


@router.delete("/{document_id}")
def delete_document(
    document_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """
    Delete an eligible document while permanently preserving its metadata and
    deletion trail in append-only `audit_logs` and `claim_status_history`.
    """
    doc = (
        db.query(Document)
        .options(
            joinedload(Document.claim),
            joinedload(Document.declared_document_type),
            joinedload(Document.classified_document_type),
        )
        .filter(Document.id == document_id)
        .first()
    )
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    claim = doc.claim or db.query(Claim).filter(Claim.id == doc.claim_id).first()
    if claim is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent claim not found.")

    ensure_claim_access(db, current_user, claim)
    _check_document_delete_eligibility(db, doc, claim, current_user, raise_on_deny=True)

    old_file_path = doc.file_path
    old_filename = doc.original_filename
    old_doc_type = (
        (doc.classified_document_type or doc.declared_document_type).name
        if (doc.classified_document_type or doc.declared_document_type)
        else "Unknown"
    )
    old_sha = doc.sha256_hash
    old_size = doc.file_size_bytes
    old_ocr_status = doc.ocr_status
    old_uploader_id = doc.uploaded_by_user_id
    old_uploaded_at = doc.uploaded_at.isoformat() if doc.uploaded_at else None

    try:
        cleanup_counts = _cleanup_document_records(db, doc)
        now = utc_now()
        record_audit_event(
            db,
            event_type="DOCUMENT_DELETED",
            target_type="document",
            target_id=document_id,
            actor=current_user,
            metadata={
                "claim_id": claim.id,
                "claim_number": claim.claim_number,
                "original_filename": old_filename,
                "document_type": old_doc_type,
                "sha256_hash": old_sha,
                "file_size_bytes": old_size,
                "ocr_status": old_ocr_status,
                "uploaded_by_user_id": old_uploader_id,
                "uploaded_at": old_uploaded_at,
                "deleted_by_role": current_user.role_code,
                **cleanup_counts,
            },
            request=request,
        )
        db.add(
            ClaimStatusHistory(
                claim_id=claim.id,
                changed_by_user_id=current_user.id,
                previous_status=claim.status,
                new_status=claim.status,
                action="Document deleted",
                actor_role=current_user.role_code,
                remarks=f"Deleted '{old_filename}' ({old_doc_type}) [doc #{document_id}].",
                is_ai_note=False,
                created_at=now,
            )
        )
        completeness = compute_claim_completeness(db, claim)
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise

    _remove_stored_file_safe(old_file_path)

    return {
        "deleted": True,
        "deleted_document_id": document_id,
        "original_filename": old_filename,
        "claim_id": claim.id,
        "claim_number": claim.claim_number,
        "completeness_score": completeness["score"],
    }


@router.post("/{document_id}/replace", status_code=status.HTTP_201_CREATED)
def replace_document(
    document_id: int,
    request: Request,
    file: UploadFile = File(...),
    document_type_id: int | None = Form(default=None),
    document_type_code: str | None = Form(default=None),
    run_ocr: bool = Form(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """
    Atomically replace an eligible uploaded document with a corrected file while
    preserving the original upload & replacement history in `audit_logs` and
    `claim_status_history`.
    """
    old_doc = (
        db.query(Document)
        .options(
            joinedload(Document.claim),
            joinedload(Document.declared_document_type),
            joinedload(Document.classified_document_type),
        )
        .filter(Document.id == document_id)
        .first()
    )
    if old_doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    claim = old_doc.claim or db.query(Claim).filter(Claim.id == old_doc.claim_id).first()
    if claim is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent claim not found.")

    ensure_claim_access(db, current_user, claim)
    _check_document_delete_eligibility(db, old_doc, claim, current_user, raise_on_deny=True)

    # Default to the original document's type when replacement doesn't specify one
    declared_type: DocumentType | None = None
    if document_type_id is not None:
        declared_type = db.query(DocumentType).filter(DocumentType.id == document_type_id).first()
    elif document_type_code and document_type_code.strip():
        declared_type = (
            db.query(DocumentType)
            .filter(DocumentType.code == document_type_code.strip().upper())
            .first()
        )
    elif old_doc.declared_document_type_id is not None:
        declared_type = (
            db.query(DocumentType)
            .filter(DocumentType.id == old_doc.declared_document_type_id)
            .first()
        )

    saved = save_validated_upload(file, db=db)

    old_file_path = old_doc.file_path
    old_filename = old_doc.original_filename
    old_sha = old_doc.sha256_hash
    old_doc_type = (
        (old_doc.classified_document_type or old_doc.declared_document_type).name
        if (old_doc.classified_document_type or old_doc.declared_document_type)
        else "Unknown"
    )

    dup_query = db.query(Document).filter(
        Document.sha256_hash == saved.sha256_hash,
        Document.id != old_doc.id,
    )
    if current_user.role_code not in ADMIN_ROLES:
        allowed_claim_ids = get_accessible_claim_ids(db, current_user)
        dup_query = dup_query.filter(Document.claim_id.in_(allowed_claim_ids))
    existing_dup = dup_query.order_by(Document.uploaded_at.asc()).first()

    now = utc_now()
    try:
        cleanup_counts = _cleanup_document_records(db, old_doc)
        new_doc = Document(
            claim_id=claim.id,
            uploaded_by_user_id=current_user.id,
            declared_document_type_id=declared_type.id if declared_type else None,
            original_filename=saved.original_filename,
            stored_filename=saved.stored_filename,
            file_path=saved.file_path,
            file_extension=saved.file_extension,
            mime_type=saved.mime_type,
            file_size_bytes=saved.file_size_bytes,
            sha256_hash=saved.sha256_hash,
            is_duplicate=existing_dup is not None,
            duplicate_of_document_id=existing_dup.id if existing_dup else None,
            is_suspicious=existing_dup is not None,
            ocr_status="PENDING",
            uploaded_at=now,
            updated_at=now,
        )
        db.add(new_doc)
        db.flush()
        record_audit_event(
            db,
            event_type="DOCUMENT_REPLACED",
            target_type="document",
            target_id=new_doc.id,
            actor=current_user,
            metadata={
                "claim_id": claim.id,
                "claim_number": claim.claim_number,
                "replaced_document_id": document_id,
                "replaced_filename": old_filename,
                "replaced_document_type": old_doc_type,
                "replaced_sha256_hash": old_sha,
                "replacement_filename": new_doc.original_filename,
                "is_duplicate": new_doc.is_duplicate,
                **cleanup_counts,
            },
            request=request,
        )
        db.add(
            ClaimStatusHistory(
                claim_id=claim.id,
                changed_by_user_id=current_user.id,
                previous_status=claim.status,
                new_status=claim.status,
                action="Document replaced",
                actor_role=current_user.role_code,
                remarks=f"Replaced '{old_filename}' [doc #{document_id}] with '{new_doc.original_filename}' [doc #{new_doc.id}].",
                is_ai_note=False,
                created_at=now,
            )
        )
        db.commit()
        db.refresh(new_doc)
    except Exception:
        db.rollback()
        _remove_stored_file_safe(saved.file_path)
        raise

    _remove_stored_file_safe(old_file_path)

    latest_ocr: OcrResult | None = None
    if run_ocr:
        ocr_out = extract_text_from_document(new_doc.file_path, new_doc.file_extension)
        latest_ocr = save_ocr_result_atomic(db, new_doc.id, ocr_out)

    analysis, extracted_dict = analyze_document_and_extract_fields(db, new_doc, latest_ocr)
    completeness = compute_claim_completeness(db, claim)
    db.commit()
    db.refresh(new_doc)

    is_staff = current_user.role_code in STAFF_ROLES
    has_reviewed_checks = (
        db.query(VerificationResult.id)
        .filter(
            VerificationResult.claim_id == claim.id,
            VerificationResult.is_human_reviewed.is_(True),
        )
        .first()
        is not None
    )
    if not is_staff and has_reviewed_checks:
        verification_summary = {
            "checks_count": 0,
            "has_suspicious_flags": bool(claim.has_suspicious_flags),
            "completeness": completeness,
            "note": "Replacement uploaded; existing human-reviewed verification checks were preserved.",
        }
    else:
        verification_summary = run_claim_verification(
            db,
            claim,
            triggered_by_user_id=current_user.id,
            triggered_by_role=current_user.role_code,
            preserve_reviewed=True,
        )
    db.refresh(new_doc)

    claim_match = compute_claim_match_for_document(
        db, new_doc, claim=claim, extracted_map=extracted_dict
    )
    serialized_doc = _serialize_doc(
        db,
        new_doc,
        allowed_claim_ids=(
            None
            if current_user.role_code in ADMIN_ROLES
            else set(get_accessible_claim_ids(db, current_user))
        ),
        current_user=current_user,
        claim=claim,
    )
    if not is_staff:
        return {
            "replaced_document_id": document_id,
            "document": serialized_doc.model_dump(),
            "upload_status": "REPLACED",
            "display_status": serialized_doc.display_status,
            "status_message": serialized_doc.status_message,
            "action_required": serialized_doc.action_required,
            "is_duplicate": new_doc.is_duplicate,
            "completeness_score": completeness["score"],
            "ocr_confidence": None,
            "classification_confidence": None,
            "claim_match": None,
            "suspicious_flags": [],
            "missing_required_fields": [],
            "verification_summary": {
                "completeness": verification_summary["completeness"],
                "note": serialized_doc.status_message,
            },
        }

    base_response: dict[str, Any] = {
        "replaced_document_id": document_id,
        "document": serialized_doc.model_dump(),
        "upload_status": "REPLACED",
        "ocr_status": new_doc.ocr_status,
        "ocr_confidence": float(latest_ocr.ocr_confidence) if (latest_ocr and latest_ocr.ocr_confidence is not None) else None,
        "ocr_error": latest_ocr.error_message if latest_ocr else None,
        "classification_confidence": float(analysis.classification_confidence) if analysis.classification_confidence is not None else None,
        "claim_match": claim_match,
        "display_status": serialized_doc.display_status,
        "status_message": serialized_doc.status_message,
        "action_required": serialized_doc.action_required,
        "is_duplicate": new_doc.is_duplicate,
        "is_suspicious": new_doc.is_suspicious,
        "suspicious_flags": analysis.suspicious_flags or [],
        "missing_required_fields": analysis.missing_required_fields or [],
        "completeness_score": completeness["score"],
        "verification_summary": {
            "checks_count": verification_summary["checks_count"],
            "has_suspicious_flags": verification_summary["has_suspicious_flags"],
            "completeness": verification_summary["completeness"],
            "note": verification_summary["note"],
        },
    }

    detail_payload = _build_document_detail_payload(db, new_doc, current_user)
    safe_extracted_map = {
        k: (mask_id_number_field(v) if k == "id_number" else mask_aadhaar_numbers(v) if isinstance(v, str) else v)
        for k, v in extracted_dict.items()
    }
    return {
        **detail_payload,
        **base_response,
        "extracted_fields_map": safe_extracted_map,
    }
