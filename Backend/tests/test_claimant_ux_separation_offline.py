"""
Offline tests verifying complete backend separation between:
- CLAIMANT: plain-language status & guidance only (no OCR/ML/match scores or internal jargon).
- Internal Staff (CLAIMS_OFFICER, VERIFIER, ADMIN, SUPER_ADMIN): full technical details intact.
"""

from __future__ import annotations

import io
import sys
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from models import VerificationResult  # noqa: E402
from routes import documents as doc_routes  # noqa: E402
from tests.test_document_replacement_and_claim_match_offline import (  # noqa: E402
    _env,
    _seed_doc,
)
from tests.test_rbac_five_roles_offline import _hdr, _now  # noqa: E402


def test_derive_claimant_document_status_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _, db = _env(tmp_path, monkeypatch, "Sample OCR text")
    db.c1.status = "SUBMITTED"

    doc = _seed_doc(
        db,
        claim=db.c1,
        uploader_id=db.u_clm1.id,
        filename="sample.pdf",
        sha="1" * 64,
        tmp_path=tmp_path,
    )

    # 1. Mismatch + editable -> Needs Attention + action_required=True
    st, msg, act = doc_routes.derive_claimant_document_status(
        db, doc, db.c1, {"match_status": "MISMATCH"}, can_delete=True
    )
    assert st == "Needs Attention"
    assert "does not match this claim" in msg
    assert act is True
    assert "OCR" not in msg and "ML" not in msg and "%" not in msg

    # 2. Mismatch + locked -> Needs Attention + action_required=False
    st, msg, act = doc_routes.derive_claimant_document_status(
        db, doc, db.c1, {"match_status": "MISMATCH"}, can_delete=False
    )
    assert st == "Needs Attention"
    assert "reviewing it" in msg
    assert act is False

    # 3. Unreadable / Failed -> Needs Attention (plain English, no OCR jargon)
    doc.ocr_status = "UNREADABLE"
    st, msg, act = doc_routes.derive_claimant_document_status(
        db, doc, db.c1, None, can_delete=True
    )
    assert st == "Needs Attention"
    assert "could not read" in msg.lower()
    assert "ocr" not in msg.lower()
    assert act is True

    # 4. Pending -> Processing
    doc.ocr_status = "PENDING"
    st, msg, act = doc_routes.derive_claimant_document_status(
        db, doc, db.c1, None, can_delete=True
    )
    assert st == "Processing"
    assert act is False

    # 5. Completed with no human review -> Under Review (never fake Accepted!)
    doc.ocr_status = "COMPLETED"
    st, msg, act = doc_routes.derive_claimant_document_status(
        db, doc, db.c1, {"match_status": "MATCH"}, can_delete=False
    )
    assert st == "Under Review"
    assert act is False

    # 6. Human-reviewed MATCH -> Accepted
    db.add(
        VerificationResult(
            claim_id=db.c1.id,
            document_id=doc.id,
            check_category="field_comparison",
            check_name="Name Match",
            verification_status="MATCH",
            severity="INFO",
            is_human_reviewed=True,
            reviewed_by_user_id=db.u_ver1.id,
            reviewed_at=_now(),
            checked_at=_now(),
        )
    )
    st, msg, act = doc_routes.derive_claimant_document_status(
        db, doc, db.c1, {"match_status": "MATCH"}, can_delete=False
    )
    assert st == "Accepted"
    assert act is False

    # 7. Rejected claim -> Rejected
    db.c1.status = "REJECTED"
    st, msg, act = doc_routes.derive_claimant_document_status(
        db, doc, db.c1, {"match_status": "MATCH"}, can_delete=False
    )
    assert st == "Rejected"
    assert act is False


def test_upload_followups_completeness_separate_claimant_from_staff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    mismatch_ocr = (
        "Claim Form Type: Death Claim\n"
        "Policy Number: LIC-DEMO-2026-002\n"
        "Policyholder Name: Vikramaditya Mehta\n"
    )
    app, db = _env(tmp_path, monkeypatch, mismatch_ocr)
    db.pol1.policy_number = "LIC-DEMO-2026-001"
    db.ph1.full_name = "Anil Madhav Deshmukh"
    db.c1.status = "SUBMITTED"
    db.c1.policy = db.pol1
    db.c1.policyholder = db.ph1
    db.c1.assigned_officer = db.u_off1

    # Seed verification mismatch result for followups
    db.add(
        VerificationResult(
            claim_id=db.c1.id,
            check_category="field_comparison",
            check_name="Policyholder Name Match",
            expected_value="Anil Madhav Deshmukh",
            extracted_value="Vikramaditya Mehta",
            verification_status="MISMATCH",
            severity="CRITICAL",
            explanation="OCR text extracted Vikramaditya Mehta (score 0%).",
            is_human_reviewed=False,
            checked_at=_now(),
        )
    )

    # Override completeness stub to include internal jargon that must be sanitized for CLAIMANT
    from routes import claims as claim_routes

    monkeypatch.setattr(
        claim_routes,
        "compute_claim_completeness",
        lambda _db, claim: {
            "claim_id": claim.id,
            "claim_number": claim.claim_number,
            "score": 50.0,
            "requiredCount": 2,
            "uploadedCount": 1,
            "missingCount": 1,
            "totalDocumentsAttached": 1,
            "checklist": [
                {
                    "id": 1,
                    "document_type_id": 1,
                    "code": "DEATH_CERTIFICATE",
                    "name": "Death Certificate",
                    "mandatory": True,
                    "status": "Uploaded",
                    "notes": "OCR unreadable/failed; manual inspection recommended.",
                    "uploaded_count": 1,
                },
                {
                    "id": 2,
                    "document_type_id": 2,
                    "code": "IDENTITY_PROOF",
                    "name": "Identity Proof",
                    "mandatory": True,
                    "status": "Uploaded",
                    "notes": "Duplicate upload flagged for human review.",
                    "uploaded_count": 1,
                },
            ],
        },
    )

    try:
        with TestClient(app) as client:
            # 1. Claimant upload response omits technical scores, flags, and OCR errors
            up = client.post(
                "/api/documents/upload",
                headers=_hdr("tok-clm1"),
                data={"claim_id": db.c1.claim_number},
                files={"file": ("wrong.pdf", io.BytesIO(b"%PDF-1.4 bad"), "application/pdf")},
            )
            assert up.status_code == 201, up.text
            body = up.json()
            assert body["display_status"] == "Needs Attention"
            assert body["action_required"] is True
            assert body["ocr_confidence"] is None
            assert body["classification_confidence"] is None
            assert body["claim_match"] is None
            assert body["suspicious_flags"] == []
            assert body["missing_required_fields"] == []
            assert "ocr_error" not in body
            assert "latest_ocr" not in body
            assert "ocr_status" not in body
            assert "ocr" not in (body["status_message"] or "").lower()
            assert "ml" not in (body["status_message"] or "").lower()

            # 2. Staff upload response retains full technical diagnostics
            up_staff = client.post(
                "/api/documents/upload",
                headers=_hdr("tok-off1"),
                data={"claim_id": db.c1.claim_number},
                files={"file": ("staff_check.pdf", io.BytesIO(b"%PDF-1.4 staff"), "application/pdf")},
            )
            assert up_staff.status_code == 201, up_staff.text
            sbody = up_staff.json()
            assert sbody["ocr_confidence"] == 94.5
            assert sbody["claim_match"]["match_status"] == "MISMATCH"
            assert sbody["claim_match"]["warning"] == "DOCUMENT-TO-CLAIM MISMATCH"
            assert "latest_ocr" in sbody

            # 3. Follow-ups sanitized for CLAIMANT, technical for staff
            clm_fu = client.get("/api/followups", headers=_hdr("tok-clm1")).json()
            assert len(clm_fu) >= 1
            for item in clm_fu:
                assert item["owner"] == "ClaimSync Team"
                assert item["category"] == "action_required"
                assert "ocr" not in item["title"].lower()
                assert "vikramaditya" not in item["title"].lower()
                assert "policyholder name match" not in item["title"].lower()

            staff_fu = client.get("/api/followups", headers=_hdr("tok-off1")).json()
            assert len(staff_fu) >= 1
            assert any("Vikramaditya" in item["title"] or "Policy" in item["title"] for item in staff_fu)
            assert all(item["category"] != "action_required" for item in staff_fu)

            # 4. Completeness notes sanitized for CLAIMANT, raw for staff
            clm_comp = client.get(
                f"/api/claims/{db.c1.claim_number}/completeness",
                headers=_hdr("tok-clm1"),
            ).json()
            notes_text = " ".join(i["notes"] for i in clm_comp["checklist"]).lower()
            assert "ocr" not in notes_text
            assert "manual inspection" not in notes_text
            assert "clearer copy" in notes_text

            staff_comp = client.get(
                f"/api/claims/{db.c1.claim_number}/completeness",
                headers=_hdr("tok-off1"),
            ).json()
            staff_notes = " ".join(i["notes"] for i in staff_comp["checklist"]).lower()
            assert "ocr unreadable" in staff_notes
    finally:
        app.dependency_overrides.clear()
