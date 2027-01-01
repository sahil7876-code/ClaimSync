"""
Offline tests for:
1. Deterministic Claim Match Score (independent of OCR & ML classification confidence),
   including the mandatory Vikramaditya Mehta vs Anil Madhav Deshmukh regression scenario.
2. Claimant document delete & replace workflows, ownership checks, staff-uploaded protection,
   locked/finalized claim restrictions, human-review locks, OCR/extraction cleanup,
   and append-only audit/timeline preservation.
"""

from __future__ import annotations

import io
import sys
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as main_module  # noqa: E402
from database import get_db  # noqa: E402
from models import (  # noqa: E402
    AuditLog,
    Claim,
    ClaimStatusHistory,
    Document,
    DocumentAnalysis,
    DocumentType,
    ExtractedField,
    Nominee,
    OcrResult,
    Policy,
    Policyholder,
    VerificationResult,
)
from routes import documents as doc_routes  # noqa: E402
from services import firebase_auth, ocr as ocr_service, verification as ver_service  # noqa: E402
from services.extraction import extract_fields_from_text, to_field_dict  # noqa: E402
from tests.test_rbac_five_roles_offline import _DB, _Q, _hdr, _now  # noqa: E402


class _DocMgmtQ(_Q):
    """Extend _Q stub to support .delete(), .update(), .scalar(), and .in_op cleanly."""

    def _source_rows(self) -> list[Any]:
        target = self.entities[0]
        col_cls = getattr(target, "class_", target)
        return list(self.session.store.get(col_cls, []))

    def _eval(self, obj: Any, expr: Any) -> bool:
        cls_name = type(expr).__name__
        if cls_name == "BinaryExpression":
            left_key = getattr(expr.left, "key", None)
            op_name = expr.operator.__name__
            if op_name == "eq" and left_key == "sha256_hash":
                return getattr(obj, "sha256_hash", None) == getattr(expr.right, "value", None)
            if op_name == "eq" and left_key == "code":
                return getattr(obj, "code", None) == getattr(expr.right, "value", None)
            if op_name == "eq" and left_key == "ocr_result_id":
                return getattr(obj, "ocr_result_id", None) == getattr(expr.right, "value", None)
            if op_name == "eq" and left_key == "duplicate_of_document_id":
                return getattr(obj, "duplicate_of_document_id", None) == getattr(expr.right, "value", None)
            if op_name == "eq" and left_key == "matched_document_id":
                return getattr(obj, "matched_document_id", None) == getattr(expr.right, "value", None)
            if op_name == "ne" and left_key == "id":
                return getattr(obj, "id", None) != getattr(expr.right, "value", None)
        return super()._eval(obj, expr)

    def _apply_filters(self, rows: list[Any]) -> list[Any]:
        return [r for r in rows if all(self._eval(r, f) for f in self._filters)]

    def scalar(self) -> Any:
        rows = self._apply_filters(self._source_rows())
        if not rows:
            return None
        target = self.entities[0]
        key = getattr(target, "key", None)
        return getattr(rows[0], key) if key else rows[0]

    def all(self) -> list[Any]:
        if len(self.entities) > 1:
            return super().all()
        rows = self._apply_filters(self._source_rows())
        target = self.entities[0]
        key = getattr(target, "key", None)
        if key and not hasattr(target, "__table__"):
            return [(getattr(r, key),) for r in rows]
        return rows

    def delete(self, synchronize_session: bool = False) -> int:  # noqa: ARG002
        target = self.entities[0]
        col_cls = getattr(target, "class_", target)
        rows = self.session.store.get(col_cls, [])
        to_remove = set(id(r) for r in self._apply_filters(rows))
        kept = [r for r in rows if id(r) not in to_remove]
        removed = len(rows) - len(kept)
        self.session.store[col_cls] = kept
        return removed

    def update(self, values: dict[Any, Any], synchronize_session: bool = False) -> int:  # noqa: ARG002
        rows = self._apply_filters(self._source_rows())
        for r in rows:
            for k, v in values.items():
                attr = getattr(k, "key", k)
                setattr(r, attr, v)
        return len(rows)


class _DocMgmtDB(_DB):
    def __init__(self, tmp_path: Path):
        super().__init__(tmp_path)
        self.rollbacks = 0

    def query(self, *entities: Any) -> _DocMgmtQ:
        return _DocMgmtQ(self, entities)

    def delete(self, obj: Any) -> None:
        rows = self.store.get(type(obj), [])
        self.store[type(obj)] = [r for r in rows if r is not obj]

    def rollback(self) -> None:
        self.rollbacks += 1


def _seed_doc(
    db: _DocMgmtDB,
    *,
    claim: Claim,
    uploader_id: int,
    filename: str,
    sha: str,
    tmp_path: Path,
    ocr_text: str = "Policy Number: LIC-DEMO-2026-001\nPolicyholder Name: Anil Madhav Deshmukh",
    ocr_conf: Decimal = Decimal("95.00"),
) -> Document:
    now = _now()
    fpath = tmp_path / filename
    fpath.write_bytes(b"%PDF-1.4 dummy content")
    doc_type = next(
        (dt for dt in db.store.get(DocumentType, []) if dt.code == "DEATH_CERTIFICATE"),
        db.store[DocumentType][0] if db.store.get(DocumentType) else None,
    )
    if doc_type is None:
        doc_type = DocumentType(
            id=1,
            code="DEATH_CERTIFICATE",
            name="Death Certificate",
            expected_fields=["policy_number", "deceased_name"],
            is_active=True,
            created_at=now,
        )
        db.add(doc_type)
    doc = Document(
        claim_id=claim.id,
        uploaded_by_user_id=uploader_id,
        declared_document_type_id=doc_type.id,
        classified_document_type_id=doc_type.id,
        original_filename=filename,
        stored_filename=f"stored_{sha[:8]}_{filename}",
        file_path=str(fpath),
        file_extension=".pdf",
        mime_type="application/pdf",
        file_size_bytes=22,
        sha256_hash=sha,
        is_duplicate=False,
        is_suspicious=False,
        ocr_status="COMPLETED",
        uploaded_at=now,
        updated_at=now,
    )
    doc.claim = claim
    doc.declared_document_type = doc_type
    doc.classified_document_type = doc_type
    db.add(doc)
    ocr = OcrResult(
        document_id=doc.id,
        engine_name="tesseract",
        ocr_status="COMPLETED",
        raw_text=ocr_text,
        cleaned_text=ocr_text,
        page_count=1,
        ocr_confidence=ocr_conf,
        is_latest=True,
        processed_at=now,
    )
    db.add(ocr)
    ef = ExtractedField(
        document_id=doc.id,
        ocr_result_id=ocr.id,
        field_name="policyholder_name",
        field_value="Anil Madhav Deshmukh",
        normalized_value="Anil Madhav Deshmukh",
        extraction_method="regex",
        ocr_confidence=ocr_conf,
        is_missing=False,
        is_unreadable=False,
        extracted_at=now,
    )
    db.add(ef)
    analysis = DocumentAnalysis(
        document_id=doc.id,
        claim_id=claim.id,
        predicted_document_type_id=doc_type.id,
        classification_method="sklearn_tfidf_logreg",
        classification_confidence=Decimal("92.00"),
        ocr_confidence=ocr_conf,
        analysis_status="COMPLETED",
        summary="Test analysis",
        analyzed_at=now,
    )
    db.add(analysis)
    doc.analysis = analysis
    return doc


def _env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ocr_text: str):
    db = _DocMgmtDB(tmp_path)
    monkeypatch.setattr(
        firebase_auth,
        "verify_firebase_token",
        lambda token: {"uid": token, "email": f"{token}@t.io"},
    )
    monkeypatch.setattr(
        doc_routes,
        "get_upload_dir",
        lambda: tmp_path,
    )
    monkeypatch.setattr(
        doc_routes,
        "resolve_stored_file_path",
        lambda fp: Path(fp) if Path(fp).is_absolute() else tmp_path / fp,
    )
    monkeypatch.setattr(
        doc_routes,
        "save_validated_upload",
        lambda upload_file, db=None: type(  # noqa: ARG005
            "Saved",
            (),
            {
                "original_filename": upload_file.filename or "replacement.pdf",
                "stored_filename": f"rep_{upload_file.filename or 'replacement.pdf'}",
                "file_path": str(tmp_path / f"rep_{upload_file.filename or 'replacement.pdf'}"),
                "file_extension": ".pdf",
                "mime_type": "application/pdf",
                "file_size_bytes": 128,
                "sha256_hash": "f" * 64,
            },
        )(),
    )
    monkeypatch.setattr(
        doc_routes,
        "extract_text_from_document",
        lambda _p, _e: ocr_service.OcrOutput(
            ocr_status="COMPLETED",
            raw_text=ocr_text,
            cleaned_text=ocr_text,
            page_count=1,
            ocr_confidence=Decimal("94.50"),
            processed_image_path=None,
            processing_time_ms=10,
            error_message=None,
        ),
    )
    monkeypatch.setattr(
        doc_routes,
        "compute_claim_completeness",
        lambda _db, claim: {
            "claim_id": claim.id,
            "claim_number": claim.claim_number,
            "score": 100.0,
            "requiredCount": 1,
            "uploadedCount": 1,
            "missingCount": 0,
            "totalDocumentsAttached": 1,
            "checklist": [],
        },
    )
    monkeypatch.setattr(
        ver_service,
        "compute_claim_completeness",
        lambda _db, claim: {
            "claim_id": claim.id,
            "claim_number": claim.claim_number,
            "score": 100.0,
            "requiredCount": 1,
            "uploadedCount": 1,
            "missingCount": 0,
            "totalDocumentsAttached": 1,
            "checklist": [],
        },
    )
    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    return app, db


# ---------------------------------------------------------------------------
# 1. Claim Match Score unit & regression tests
# ---------------------------------------------------------------------------
def test_regression_vikramaditya_mehta_vs_anil_madhav_deshmukh():
    doc_text = (
        "Claim Form Type: Death Claim\n"
        "Policy Number: LIC-DEMO-2026-002\n"
        "Policyholder Name: Vikramaditya Mehta\n"
        "Claimant Name: Kavita Mehta\n"
        "Nominee Name: Kavita Mehta\n"
        "Relationship: Spouse\n"
        "Incident Date: 02/09/2026\n"
        "Incident Location: Mumbai, Maharashtra\n"
        "Claim Amount: 2500000\n"
    )
    items, _missing = extract_fields_from_text(doc_text, [])
    extracted = to_field_dict(items)
    assert extracted["policy_number"] == "LIC-DEMO-2026-002"
    assert extracted["policyholder_name"] == "Vikramaditya Mehta"
    assert extracted["relationship"] == "Spouse"

    # Case A: Both policyholder name AND policy number mismatch
    res_both = ver_service.compute_claim_match(
        extracted,
        policy_number="LIC-DEMO-2026-001",
        policyholder_name="Anil Madhav Deshmukh",
        claimant_name="Sunita Deshmukh",
        nominee_name="Sunita Deshmukh",
        nominee_relationship="Spouse",
    )
    assert res_both["claim_match_score"] < 10.0
    assert res_both["match_status"] == "MISMATCH"
    assert res_both["warning"] == "DOCUMENT-TO-CLAIM MISMATCH"
    assert "policyholder_name" in res_both["mismatched_fields"]
    assert "policy_number" in res_both["mismatched_fields"]
    assert res_both["human_review_required"] is True
    reasons = " ".join(res_both["match_reasons"])
    assert "Vikramaditya Mehta" in reasons
    assert "Anil Madhav Deshmukh" in reasons

    # Case B: Policy number unavailable in comparison, policyholder name still mismatches
    res_holder_only = ver_service.compute_claim_match(
        extracted,
        policy_number=None,
        policyholder_name="Anil Madhav Deshmukh",
        nominee_name="Kavita Mehta",
        nominee_relationship="Spouse",
    )
    assert res_holder_only["claim_match_score"] < 10.0
    assert res_holder_only["match_status"] == "MISMATCH"
    assert res_holder_only["warning"] == "DOCUMENT-TO-CLAIM MISMATCH"
    assert "policy_number" in res_holder_only["missing_fields"]


def test_claim_match_exact_normalized_and_missing_fields():
    exact = ver_service.compute_claim_match(
        {
            "policy_number": "  pol - demo 2026 001 ",
            "policyholder_name": "  Anil.  Madhav   Deshmukh ",
            "claimant_name": "Sunita, Deshmukh",
            "nominee_name": "SUNITA DESHMUKH",
            "relationship": " spouse ",
        },
        policy_number="POL-DEMO-2026-001",
        policyholder_name="Anil Madhav Deshmukh",
        claimant_name="Sunita Deshmukh",
        nominee_name="Sunita Deshmukh",
        nominee_relationship="Spouse",
    )
    assert exact["claim_match_score"] == 100.0
    assert exact["match_status"] == "MATCH"
    assert exact["warning"] is None
    assert exact["mismatched_fields"] == []
    assert exact["missing_fields"] == []

    # Missing extracted fields never earn points or produce MATCH
    empty = ver_service.compute_claim_match(
        {},
        policy_number="POL-DEMO-2026-001",
        policyholder_name="Anil Madhav Deshmukh",
    )
    assert empty["claim_match_score"] == 0.0
    assert empty["match_status"] == "UNVERIFIED"
    assert set(["policy_number", "policyholder_name"]).issubset(set(empty["missing_fields"]))

    # Policy number mismatch alone cannot be hidden by matching names
    pol_only = ver_service.compute_claim_match(
        {
            "policy_number": "LIC-WRONG-999",
            "policyholder_name": "Anil Madhav Deshmukh",
            "claimant_name": "Sunita Deshmukh",
            "nominee_name": "Sunita Deshmukh",
            "relationship": "Spouse",
        },
        policy_number="LIC-DEMO-2026-001",
        policyholder_name="Anil Madhav Deshmukh",
        claimant_name="Sunita Deshmukh",
        nominee_name="Sunita Deshmukh",
        nominee_relationship="Spouse",
    )
    assert pol_only["match_status"] == "MISMATCH"
    assert pol_only["warning"] == "DOCUMENT-TO-CLAIM MISMATCH"
    assert pol_only["claim_match_score"] <= 25.0


# ---------------------------------------------------------------------------
# 2. Document Delete & Replace RBAC, Integrity & Audit Tests
# ---------------------------------------------------------------------------
def test_claimant_delete_and_replace_workflows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    mismatch_ocr = (
        "Claim Form Type: Death Claim\n"
        "Policy Number: LIC-DEMO-2026-002\n"
        "Policyholder Name: Vikramaditya Mehta\n"
        "Claimant Name: Kavita Mehta\n"
        "Relationship: Spouse\n"
    )
    app, db = _env(tmp_path, monkeypatch, mismatch_ocr)
    db.pol1.policy_number = "LIC-DEMO-2026-001"
    db.ph1.full_name = "Anil Madhav Deshmukh"
    db.c1.status = "SUBMITTED"
    db.c1.policy = db.pol1
    db.c1.policyholder = db.ph1

    own_doc = _seed_doc(db, claim=db.c1, uploader_id=db.u_clm1.id, filename="wrong.pdf", sha="a" * 64, tmp_path=tmp_path)
    staff_doc = _seed_doc(db, claim=db.c1, uploader_id=db.u_admin.id, filename="staff.pdf", sha="b" * 64, tmp_path=tmp_path)
    other_claim_doc = _seed_doc(db, claim=db.c2, uploader_id=db.u_clm2.id, filename="other.pdf", sha="c" * 64, tmp_path=tmp_path)

    # Seed unreviewed check referencing own_doc
    vr = VerificationResult(
        claim_id=db.c1.id,
        document_id=own_doc.id,
        check_category="field_comparison",
        check_name="Policy Number Match",
        verification_status="MISMATCH",
        severity="CRITICAL",
        is_human_reviewed=False,
        checked_at=_now(),
    )
    db.add(vr)

    try:
        with TestClient(app) as client:
            # Unauthenticated -> 401
            assert client.delete(f"/api/documents/{own_doc.id}").status_code == 401

            # Claimant cannot delete another claimant's document -> 403
            assert (
                client.delete(
                    f"/api/documents/{other_claim_doc.id}", headers=_hdr("tok-clm1")
                ).status_code
                == 403
            )

            # VERIFIER cannot delete -> 403
            assert (
                client.delete(
                    f"/api/documents/{own_doc.id}", headers=_hdr("tok-ver1")
                ).status_code
                == 403
            )

            # Claimant cannot delete staff-uploaded document -> 403
            assert (
                client.delete(
                    f"/api/documents/{staff_doc.id}", headers=_hdr("tok-clm1")
                ).status_code
                == 403
            )

            # Claimant replace on eligible own document succeeds, preserves audit,
            # and returns plain-language status WITHOUT exposing OCR/ML/match scores
            rep = client.post(
                f"/api/documents/{own_doc.id}/replace",
                headers=_hdr("tok-clm1"),
                files={"file": ("corrected.pdf", io.BytesIO(b"%PDF-1.4 new"), "application/pdf")},
            )
            assert rep.status_code == 201, rep.text
            rep_body = rep.json()
            assert rep_body["replaced_document_id"] == own_doc.id
            assert rep_body["upload_status"] == "REPLACED"
            assert rep_body["display_status"] == "Needs Attention"
            assert "does not match this claim" in (rep_body["status_message"] or "")
            assert rep_body["action_required"] is True
            # No internal technical scores or staff-only OCR text leaked to claimant
            assert rep_body["claim_match"] is None
            assert rep_body["ocr_confidence"] is None
            assert rep_body["classification_confidence"] is None
            assert rep_body["suspicious_flags"] == []
            assert rep_body["missing_required_fields"] == []
            assert "latest_ocr" not in rep_body
            assert rep_body["document"]["ocr_confidence"] is None
            assert rep_body["document"]["classification_confidence"] is None
            assert rep_body["document"]["claim_match"] is None
            assert rep_body["document"]["display_status"] == "Needs Attention"

            # Staff (ADMIN, CLAIMS_OFFICER, VERIFIER, SUPER_ADMIN) STILL receive full
            # independent OCR, ML classification, and Claim Match scores on list & claim detail!
            new_doc_id = rep_body["document"]["id"]
            for staff_tok in ("tok-admin", "tok-off1", "tok-ver1", "tok-super"):
                s_docs = client.get("/api/documents", headers=_hdr(staff_tok))
                assert s_docs.status_code == 200, staff_tok
                s_doc = next(d for d in s_docs.json() if d["id"] == new_doc_id)
                assert float(s_doc["ocr_confidence"]) == 94.5
                assert s_doc["claim_match"]["match_status"] == "MISMATCH"
                assert s_doc["claim_match"]["warning"] == "DOCUMENT-TO-CLAIM MISMATCH"
                assert s_doc["claim_match"]["claim_match_score"] < 10.0

                s_claim = client.get(f"/api/claims/{db.c1.claim_number}", headers=_hdr(staff_tok))
                assert s_claim.status_code == 200
                sc_doc = next(d for d in s_claim.json()["documents"] if d["id"] == new_doc_id)
                assert float(sc_doc["ocr_confidence"]) == 94.5
                assert sc_doc["claim_match"]["match_status"] == "MISMATCH"

            # Claimant on list & claim detail gets plain-language status and NO raw scores
            c_docs = client.get("/api/documents", headers=_hdr("tok-clm1")).json()
            c_doc = next(d for d in c_docs if d["id"] == new_doc_id)
            assert c_doc["display_status"] == "Needs Attention"
            assert c_doc["ocr_confidence"] is None
            assert c_doc["classification_confidence"] is None
            assert c_doc["claim_match"] is None

            c_claim = client.get(f"/api/claims/{db.c1.claim_number}", headers=_hdr("tok-clm1")).json()
            cc_doc = next(d for d in c_claim["documents"] if d["id"] == new_doc_id)
            assert cc_doc["display_status"] == "Needs Attention"
            assert cc_doc["ocr_confidence"] is None
            assert cc_doc["classification_confidence"] is None
            assert cc_doc["claim_match"] is None
            # Old doc removed, dependent OCR/extracted cleaned up, audit log & timeline preserved
            assert all(d.id != own_doc.id for d in db.store[Document])
            assert all(o.document_id != own_doc.id for o in db.store[OcrResult])
            assert all(e.document_id != own_doc.id for e in db.store[ExtractedField])
            assert any(a.event_type == "DOCUMENT_REPLACED" for a in db.store[AuditLog])
            assert any(h.action == "Document replaced" for h in db.store[ClaimStatusHistory])

            # Delete the newly uploaded doc -> 200, repeated delete -> 404
            del_ok = client.delete(f"/api/documents/{new_doc_id}", headers=_hdr("tok-clm1"))
            assert del_ok.status_code == 200, del_ok.text
            assert del_ok.json()["deleted"] is True
            assert any(a.event_type == "DOCUMENT_DELETED" for a in db.store[AuditLog])
            assert any(h.action == "Document deleted" for h in db.store[ClaimStatusHistory])
            assert (
                client.delete(f"/api/documents/{new_doc_id}", headers=_hdr("tok-clm1")).status_code
                == 404
            )

            # Locked claim status (UNDER_REVIEW) blocks claimant deletion -> 409
            locked_doc = _seed_doc(db, claim=db.c1, uploader_id=db.u_clm1.id, filename="locked.pdf", sha="d" * 64, tmp_path=tmp_path)
            db.c1.status = "UNDER_REVIEW"
            assert (
                client.delete(
                    f"/api/documents/{locked_doc.id}", headers=_hdr("tok-clm1")
                ).status_code
                == 409
            )

            # Finalized claim (APPROVED) blocks claimant deletion -> 400
            db.c1.status = "APPROVED"
            assert (
                client.delete(
                    f"/api/documents/{locked_doc.id}", headers=_hdr("tok-clm1")
                ).status_code
                == 400
            )

            # Human-reviewed verification check blocks claimant deletion even on SUBMITTED -> 409
            db.c1.status = "SUBMITTED"
            db.add(
                VerificationResult(
                    claim_id=db.c1.id,
                    document_id=locked_doc.id,
                    check_category="field_comparison",
                    check_name="Reviewed Check",
                    verification_status="MATCH",
                    severity="INFO",
                    is_human_reviewed=True,
                    reviewed_by_user_id=db.u_ver1.id,
                    reviewed_at=_now(),
                    checked_at=_now(),
                )
            )
            assert (
                client.delete(
                    f"/api/documents/{locked_doc.id}", headers=_hdr("tok-clm1")
                ).status_code
                == 409
            )
    finally:
        app.dependency_overrides.clear()
