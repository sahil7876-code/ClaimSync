"""
Dedicated offline tests for P0 fixes:
1. Aadhaar privacy masking (context-aware free text, explicit field masking,
   OCR persistence, extraction, legacy API response defense-in-depth, audit metadata,
   and false-positive protection for bank account / policy / IFSC identifiers).
2. PAN field-specific masking.
3. BANK_PROOF canonical classification, legacy NOMINEE_DOCUMENT alias handling,
   and DocumentType DB resolution.

Note: Uses synthetic placeholder values only (never real identity numbers).
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as main_module  # noqa: E402
from database import get_db  # noqa: E402
from models import AuditLog, Document, DocumentType, ExtractedField, OcrResult, VerificationResult  # noqa: E402
from services import audit as audit_service  # noqa: E402
from services import classification  # noqa: E402
from services import firebase_auth  # noqa: E402
from services import ocr as ocr_service  # noqa: E402
from services import verification as verification_service  # noqa: E402
from services.extraction import extract_fields_from_text, normalize_field_value  # noqa: E402
from tests.test_rbac_five_roles_offline import _DB, _hdr, _now  # noqa: E402
from utils.pii import (  # noqa: E402
    is_aadhaar_like,
    mask_aadhaar_field,
    mask_aadhaar_numbers,
    mask_id_number_field,
    mask_pan_field,
)


def test_aadhaar_masking_formats_and_idempotency():
    # Contiguous (with Aadhaar context)
    s_contig = "Aadhaar No: 123456789012"
    masked_contig = mask_aadhaar_numbers(s_contig)
    assert masked_contig == "Aadhaar No: XXXX XXXX 9012"
    assert "123456789012" not in masked_contig
    assert mask_aadhaar_numbers(masked_contig) == masked_contig

    # Space-separated
    s_space = "ID Card 1234 5678 9012 verified"
    masked_space = mask_aadhaar_numbers(s_space)
    assert masked_space == "ID Card XXXX XXXX 9012 verified"
    assert "1234 5678 9012" not in masked_space
    assert mask_aadhaar_numbers(masked_space) == masked_space

    # Hyphen-separated
    s_hyphen = "UID: 1234-5678-9012"
    masked_hyphen = mask_aadhaar_numbers(s_hyphen)
    assert masked_hyphen == "UID: XXXX XXXX 9012"
    assert "1234-5678-9012" not in masked_hyphen
    assert mask_aadhaar_numbers(masked_hyphen) == masked_hyphen

    # Already masked stays unchanged
    assert mask_aadhaar_field("XXXX XXXX 9012") == "XXXX XXXX 9012"
    assert mask_aadhaar_field("XXXX-XXXX-9012") == "XXXX XXXX 9012"
    assert is_aadhaar_like("XXXX XXXX 9012") is False
    assert is_aadhaar_like("1234 5678 9012") is True
    assert is_aadhaar_like("1234-5678-9012") is True
    assert is_aadhaar_like("123456789012") is True


def test_false_positive_protection_for_bank_policy_and_ifsc():
    # 12-digit bank account number near bank/account label must remain intact
    bank_text = "Savings Account Number: 400123456789\nIFSC Code: SBIN0001234"
    assert mask_aadhaar_numbers(bank_text) == bank_text

    # Unlabelled standalone 12-digit contiguous number without Aadhaar context stays intact
    plain_ref = "Transaction Ref 987654321098 completed"
    assert mask_aadhaar_numbers(plain_ref) == plain_ref

    # Policy numbers must remain intact
    policy_text = "Policy No: POL-2026-1234-5678\nPolicy Number: LIC-DEMO-2026-001"
    assert mask_aadhaar_numbers(policy_text) == policy_text

    # Aadhaar on next line after a policy number line must still be masked
    multiline = "Policy No: POL-2026-001\nAadhaar Card\n1234 5678 9012"
    masked = mask_aadhaar_numbers(multiline)
    assert "POL-2026-001" in masked
    assert "1234 5678 9012" not in masked
    assert "XXXX XXXX 9012" in masked


def test_extraction_masks_aadhaar_and_pan_without_affecting_other_fields():
    aadhaar_doc = (
        "Unique Identification Authority\n"
        "Full Name: Sample Person\n"
        "1234 5678 9012\n"
        "Account Number: 400123456789\n"
        "Policy No: POL-2026-7788\n"
        "IFSC Code: SBIN0001234\n"
    )
    items, _ = extract_fields_from_text(
        aadhaar_doc, ["full_name", "id_number", "account_number", "policy_number", "ifsc_code"]
    )
    by_name = {i.field_name: i for i in items}
    assert by_name["id_number"].field_value == "XXXX XXXX 9012"
    assert by_name["id_number"].normalized_value == "XXXX XXXX 9012"
    assert by_name["account_number"].normalized_value == "400123456789"
    assert by_name["policy_number"].normalized_value == "POL-2026-7788"
    assert by_name["ifsc_code"].normalized_value == "SBIN0001234"

    # PAN field-specific masking (last 4 preserved, idempotent)
    pan_doc = "Income Tax Department\nPAN Card\nABCDE1234F\nFull Name: Sample Person"
    pan_items, _ = extract_fields_from_text(pan_doc, ["id_number"])
    pan_item = next(i for i in pan_items if i.field_name == "id_number")
    assert pan_item.field_value == "XXXXXX234F"
    assert pan_item.normalized_value == "XXXXXX234F"
    assert mask_pan_field("XXXXXX234F") == "XXXXXX234F"
    assert normalize_field_value("id_number", "ABCDE1234F") == "XXXXXX234F"
    assert mask_id_number_field("1234-5678-9012") == "XXXX XXXX 9012"


def test_save_ocr_result_atomic_masks_raw_and_cleaned_text():
    saved_rows: list[Any] = []
    fake_doc = SimpleNamespace(id=1, ocr_status="PENDING", updated_at=None)

    class _FakeQ:
        def __init__(self, target: Any):
            self.target = target

        def filter(self, *_a: Any) -> "_FakeQ":
            return self

        def with_for_update(self) -> "_FakeQ":
            return self

        def first(self) -> Any:
            return fake_doc if self.target is Document else None

        def update(self, *_a: Any, **_kw: Any) -> int:
            return 0

    class _FakeDB:
        def query(self, target: Any) -> _FakeQ:
            return _FakeQ(target)

        def flush(self) -> None:
            return None

        def add(self, obj: Any) -> None:
            saved_rows.append(obj)

        def commit(self) -> None:
            return None

        def refresh(self, _obj: Any) -> None:
            return None

        def rollback(self) -> None:
            return None

    output = ocr_service.OcrOutput(
        ocr_status="COMPLETED",
        raw_text="Aadhaar Card\n1234 5678 9012\nAccount No: 400123456789",
        cleaned_text="Aadhaar No: 123456789012\nAccount No: 400123456789",
        ocr_confidence=None,
        page_count=1,
        processed_image_path=None,
        processing_time_ms=10,
        error_message="Err near 1234-5678-9012",
    )
    row = ocr_service.save_ocr_result_atomic(_FakeDB(), 1, output)  # type: ignore[arg-type]
    assert isinstance(row, OcrResult)
    assert "1234 5678 9012" not in (row.raw_text or "")
    assert "XXXX XXXX 9012" in (row.raw_text or "")
    assert "123456789012" not in (row.cleaned_text or "")
    assert "XXXX XXXX 9012" in (row.cleaned_text or "")
    assert "400123456789" in (row.cleaned_text or "")
    assert "1234-5678-9012" not in (row.error_message or "")


def test_legacy_unmasked_db_records_are_masked_in_api_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    db = _DB(tmp_path)
    monkeypatch.setattr(
        firebase_auth,
        "verify_firebase_token",
        lambda token: {"uid": token, "email": f"{token}@t.io"},
    )
    # Seed legacy unmasked OCR, extracted field, and verification result directly in stub DB
    legacy_ocr = OcrResult(
        id=801,
        document_id=db.d1.id,
        engine_name="tesseract",
        ocr_status="COMPLETED",
        raw_text="Aadhaar No: 1234 5678 9012",
        cleaned_text="Aadhaar No: 123456789012",
        page_count=1,
        is_latest=True,
        processed_at=_now(),
    )
    legacy_field = ExtractedField(
        id=802,
        document_id=db.d1.id,
        ocr_result_id=801,
        field_name="id_number",
        field_value="1234 5678 9012",
        normalized_value="123456789012",
        extraction_method="regex",
        is_missing=False,
        is_unreadable=False,
        extracted_at=_now(),
    )
    legacy_vr = VerificationResult(
        id=803,
        claim_id=db.c1.id,
        document_id=db.d1.id,
        check_category="field_comparison",
        check_name="ID Check",
        expected_value="XXXX XXXX 9012",
        extracted_value="1234-5678-9012",
        verification_status="MATCH",
        severity="INFO",
        explanation="Matched 1234 5678 9012",
        is_human_reviewed=False,
        checked_at=_now(),
    )
    db.store[OcrResult].append(legacy_ocr)
    db.store[ExtractedField].append(legacy_field)
    db.store[VerificationResult].append(legacy_vr)

    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app) as client:
            res = client.get(f"/api/documents/{db.d1.id}", headers=_hdr("tok-admin"))
            assert res.status_code == 200
            body = res.json()
            assert body["latest_ocr"]["raw_text"] == "Aadhaar No: XXXX XXXX 9012"
            assert body["latest_ocr"]["cleaned_text"] == "Aadhaar No: XXXX XXXX 9012"
            id_ef = next(f for f in body["extracted_fields"] if f["field_name"] == "id_number")
            assert id_ef["field_value"] == "XXXX XXXX 9012"
            assert id_ef["normalized_value"] == "XXXX XXXX 9012"
            vr_hit = next(v for v in body["verification_results"] if v["id"] == 803)
            assert vr_hit["extracted_value"] == "XXXX XXXX 9012"
            assert "1234 5678 9012" not in vr_hit["explanation"]

        # Confirm underlying legacy DB object was NOT mutated by serialization
        assert legacy_ocr.raw_text == "Aadhaar No: 1234 5678 9012"
        assert legacy_field.field_value == "1234 5678 9012"
    finally:
        app.dependency_overrides.clear()


def test_audit_metadata_sanitization_masks_aadhaar_and_drops_secrets():
    cleaned = audit_service.sanitize_metadata(
        {
            "password": "secret-value",
            "note": "User referenced Aadhaar 1234 5678 9012 and UID 1234-5678-9012",
            "nested": {"id_ref": "Aadhaar No: 123456789012", "account": "Account No: 400123456789"},
            "items": ["1234 5678 9012", {"token": "drop-me", "text": "UID 1234-5678-9012"}],
        }
    )
    assert cleaned is not None
    assert "password" not in cleaned
    assert "1234 5678 9012" not in cleaned["note"]
    assert "1234-5678-9012" not in cleaned["note"]
    assert "XXXX XXXX 9012" in cleaned["note"]
    assert cleaned["nested"]["id_ref"] == "Aadhaar No: XXXX XXXX 9012"
    assert cleaned["nested"]["account"] == "Account No: 400123456789"
    assert cleaned["items"][0] == "XXXX XXXX 9012"
    assert "token" not in cleaned["items"][1]
    assert cleaned["items"][1]["text"] == "UID XXXX XXXX 9012"


def test_bank_proof_classification_and_legacy_alias_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Trained artifact & rules classify bank proof variants to canonical BANK_PROOF
    for text in (
        "Cancelled Cheque for claim payout account holder name IFSC SBIN0001234 account number 12345678",
        "Bank Passbook first page copy account holder branch IFSC HDFC0004321 savings account number",
        "Bank Proof verification document IFSC code ICIC0009999 branch MICR account number",
    ):
        res = classification.classify_document(text)
        assert res.document_type_code == "BANK_PROOF"
        assert res.document_type_code != "NOMINEE_DOCUMENT"

    # Evaluation report no longer uses NOMINEE_DOCUMENT
    report = classification.load_evaluation_report()
    assert report is not None
    assert "BANK_PROOF" in report["labels"]
    assert "NOMINEE_DOCUMENT" not in report["labels"]

    # Legacy model emitting NOMINEE_DOCUMENT is normalized transparently to BANK_PROOF
    class _LegacyModel:
        classes_ = np.array(["ID_PROOF", "NOMINEE_DOCUMENT"])

        def predict_proba(self, _xs: list[str]) -> np.ndarray:
            return np.array([[0.10, 0.90]])

    monkeypatch.setattr(classification, "load_ml_model", lambda: _LegacyModel())
    aliased = classification.classify_document("nominee bank mandate cancelled cheque ifsc")
    assert aliased.document_type_code == "BANK_PROOF"
    assert float(aliased.classification_confidence) == 90.0

    # Verification analysis resolves BANK_PROOF to existing DB DocumentType row (id=5)
    from tests.test_rbac_five_roles_offline import _Q

    class _DeletableQ(_Q):
        def delete(self) -> int:
            rows = self._filtered()
            store_list = self.session.store.get(self.entities[0], [])
            for r in rows:
                if r in store_list:
                    store_list.remove(r)
            return len(rows)

    class _DeletableDB(_DB):
        def query(self, *entities: Any) -> _DeletableQ:
            return _DeletableQ(self, entities)

    db = _DeletableDB(tmp_path)
    bp_dt = DocumentType(
        id=5,
        code="BANK_PROOF",
        name="Bank Proof",
        expected_fields=["account_holder_name", "account_number", "ifsc_code"],
        is_active=True,
    )
    db.store[DocumentType].append(bp_dt)
    bank_ocr = OcrResult(
        id=950,
        document_id=db.d1.id,
        engine_name="tesseract",
        ocr_status="COMPLETED",
        raw_text="Cancelled Cheque IFSC SBIN0001234 Account Number: 400123456789",
        cleaned_text="Cancelled Cheque IFSC SBIN0001234 Account Number: 400123456789",
        ocr_confidence=None,
        page_count=1,
        is_latest=True,
        processed_at=_now(),
    )
    analysis, _ = verification_service.analyze_document_and_extract_fields(db, db.d1, bank_ocr)  # type: ignore[arg-type]
    assert analysis.predicted_document_type_id == 5
    assert db.d1.classified_document_type_id == 5


def test_mixed_separator_nbsp_and_boundary_edge_cases():
    # 1. Mixed space and hyphen separators
    mixed = "Aadhaar: 1234 5678-9012"
    assert mask_aadhaar_numbers(mixed) == "Aadhaar: XXXX XXXX 9012"
    assert is_aadhaar_like("1234 5678-9012") is True
    assert mask_aadhaar_numbers(mask_aadhaar_numbers(mixed)) == "Aadhaar: XXXX XXXX 9012"

    # 2. Non-breaking spaces (NBSP \u00a0)
    nbsp = "Aadhaar: 1234\u00a05678\u00a09012"
    assert mask_aadhaar_numbers(nbsp) == "Aadhaar: XXXX XXXX 9012"
    assert is_aadhaar_like("1234\u00a05678\u00a09012") is True

    # Other Unicode horizontal space separator (en space \u2002)
    enspace = "UID: 1234\u20025678\t9012"
    assert mask_aadhaar_numbers(enspace) == "UID: XXXX XXXX 9012"

    # Never matches across newlines
    across_lines = "Code 1234\n5678\n9012"
    assert mask_aadhaar_numbers(across_lines) == across_lines

    # 3. Account number and Aadhaar on the same line
    same_line = "Account No: 400123456789 Aadhaar: 1234 5678 9012"
    masked_same = mask_aadhaar_numbers(same_line)
    assert "400123456789" in masked_same
    assert "1234 5678 9012" not in masked_same
    assert "XXXX XXXX 9012" in masked_same

    # 4. Invalid 11-digit and 13-digit values remain unmasked / False
    assert is_aadhaar_like("12345678901") is False
    assert is_aadhaar_like("1234567890123") is False
    assert mask_aadhaar_numbers("Aadhaar: 12345678901") == "Aadhaar: 12345678901"
    assert mask_aadhaar_numbers("Aadhaar: 1234567890123") == "Aadhaar: 1234567890123"

    # 5. Indian phone numbers remain unchanged
    for phone in (
        "Phone: +91 9876543210",
        "Mobile: +91-98765-43210",
        "Tel: 020 25678901",
    ):
        assert mask_aadhaar_numbers(phone) == phone


def test_verification_claims_and_followups_endpoints_mask_aadhaar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    db = _DB(tmp_path)
    monkeypatch.setattr(
        firebase_auth,
        "verify_firebase_token",
        lambda token: {"uid": token, "email": f"{token}@t.io"},
    )
    legacy_vr = VerificationResult(
        id=910,
        claim_id=db.c1.id,
        document_id=db.d1.id,
        check_category="field_comparison",
        check_name="Identity Match",
        expected_value="UID 1234 5678 9012",
        extracted_value="1234\u00a05678-9012",
        verification_status="MISMATCH",
        severity="WARNING",
        explanation="Conflict near Aadhaar 1234 5678-9012",
        reviewer_notes="Legacy note 1234-5678-9012",
        is_human_reviewed=False,
        checked_at=_now(),
    )
    db.store[VerificationResult].append(legacy_vr)

    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app) as client:
            # 7. GET /api/verification/{claim_identifier}
            v_res = client.get("/api/verification/CLM-1", headers=_hdr("tok-ver1"))
            assert v_res.status_code == 200
            item = next(x for x in v_res.json() if x["id"] == 910)
            assert item["expected_value"] == "UID XXXX XXXX 9012"
            assert item["extracted_value"] == "XXXX XXXX 9012"
            assert item["explanation"] == "Conflict near Aadhaar XXXX XXXX 9012"
            assert item["reviewer_notes"] == "Legacy note XXXX XXXX 9012"

            # 8. GET /api/claims/{id} and GET /api/claims/{id}/verification
            c_res = client.get("/api/claims/CLM-1", headers=_hdr("tok-admin"))
            assert c_res.status_code == 200
            c_vr = next(x for x in c_res.json()["verification_results"] if x["id"] == 910)
            assert c_vr["extracted_value"] == "XXXX XXXX 9012"
            assert c_vr["reviewer_notes"] == "Legacy note XXXX XXXX 9012"

            cv_res = client.get("/api/claims/CLM-1/verification", headers=_hdr("tok-off1"))
            assert cv_res.status_code == 200
            cv_vr = next(x for x in cv_res.json() if x["id"] == 910)
            assert cv_vr["expected_value"] == "UID XXXX XXXX 9012"
            assert cv_vr["explanation"] == "Conflict near Aadhaar XXXX XXXX 9012"

            # 9. GET /api/followups masks vr.extracted_value / vr.explanation in title
            f_res = client.get("/api/followups", headers=_hdr("tok-admin"))
            assert f_res.status_code == 200
            fu = next(x for x in f_res.json() if x["id"] == "vr-910")
            assert "1234" not in fu["title"]
            assert "XXXX XXXX 9012" in fu["title"]

            # 6. PATCH /api/verification/results/{id}/review masks reviewer_notes BEFORE persistence
            rev_res = client.patch(
                "/api/verification/results/910/review",
                headers=_hdr("tok-ver1"),
                json={"reviewer_notes": "Checked Aadhaar 1234 5678-9012 and UID 1234\u00a05678\u00a09012"},
            )
            assert rev_res.status_code == 200
            assert "1234" not in legacy_vr.reviewer_notes
            assert legacy_vr.reviewer_notes == "Checked Aadhaar XXXX XXXX 9012 and UID XXXX XXXX 9012"
            assert rev_res.json()["reviewer_notes"] == legacy_vr.reviewer_notes
    finally:
        app.dependency_overrides.clear()


def test_verification_run_response_masks_aadhaar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    db = _DB(tmp_path)
    monkeypatch.setattr(
        firebase_auth,
        "verify_firebase_token",
        lambda token: {"uid": token, "email": f"{token}@t.io"},
    )
    monkeypatch.setattr(
        "routes.verification.run_claim_verification",
        lambda *_a, **_kw: {"claim_id": db.c1.id, "checks_count": 1, "has_suspicious_flags": False},
    )
    db.store[VerificationResult].append(
        VerificationResult(
            id=920,
            claim_id=db.c1.id,
            document_id=db.d1.id,
            check_category="field_comparison",
            check_name="Run Mask Check",
            expected_value="1234-5678-9012",
            extracted_value="1234 5678-9012",
            verification_status="MATCH",
            severity="INFO",
            explanation="Seen 1234\u00a05678\u00a09012",
            reviewer_notes=None,
            is_human_reviewed=False,
            checked_at=_now(),
        )
    )
    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app) as client:
            res = client.post(
                "/api/verification/run",
                headers=_hdr("tok-ver1"),
                json={"claim_id": "CLM-1"},
            )
            assert res.status_code == 200
            hit = next(x for x in res.json()["results"] if x["id"] == 920)
            assert hit["expected_value"] == "XXXX XXXX 9012"
            assert hit["extracted_value"] == "XXXX XXXX 9012"
            assert hit["explanation"] == "Seen XXXX XXXX 9012"
    finally:
        app.dependency_overrides.clear()


def test_bank_proof_keyword_and_filename_fallbacks(monkeypatch: pytest.MonkeyPatch):
    # Force rule-based / filename fallback (no ML model)
    monkeypatch.setattr(classification, "load_ml_model", lambda: None)

    # 10. BANK_PROOF keyword fallback without ML
    kw_res = classification.classify_document("Cancelled cheque copy with IFSC code SBIN0001234 and account number")
    assert kw_res.method == "rule_keyword"
    assert kw_res.document_type_code == "BANK_PROOF"

    # 11. BANK_PROOF filename-hint fallback on empty OCR text
    fn_res = classification.classify_document("", original_filename="nominee_cancelled_cheque.png")
    assert fn_res.method == "filename_hint_only"
    assert fn_res.document_type_code == "BANK_PROOF"


def test_ocr_exception_path_masks_aadhaar(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # 12. Exception message containing Aadhaar-like text must be masked
    dummy = tmp_path / "sample.png"
    dummy.write_bytes(b"\x89PNG\r\n\x1a\nfake")
    monkeypatch.setattr(ocr_service, "configure_tesseract", lambda: "tesseract")
    monkeypatch.setattr(
        ocr_service.Image,
        "open",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("Bad input near 1234 5678-9012")),
    )
    out = ocr_service.extract_text_from_document(str(dummy), "png")
    assert out.ocr_status == "FAILED"
    assert out.error_message is not None
    assert "1234 5678-9012" not in out.error_message
    assert "XXXX XXXX 9012" in out.error_message


def test_repeated_spaces_mixed_unicode_separators_and_protections():
    # Double spaces
    double_sp = "Aadhaar: 1234  5678  9012"
    assert mask_aadhaar_numbers(double_sp) == "Aadhaar: XXXX XXXX 9012"
    assert is_aadhaar_like("1234  5678  9012") is True
    assert mask_aadhaar_numbers(mask_aadhaar_numbers(double_sp)) == "Aadhaar: XXXX XXXX 9012"

    # Mixed separators with repeated spaces / hyphens
    mixed_rep = "UID: 1234  -  5678   9012"
    assert mask_aadhaar_numbers(mixed_rep) == "UID: XXXX XXXX 9012"
    assert is_aadhaar_like("1234  -  5678   9012") is True
    assert mask_aadhaar_numbers(mask_aadhaar_numbers(mixed_rep)) == "UID: XXXX XXXX 9012"

    # Repeated NBSP / Unicode whitespace
    uni_rep = "Aadhaar: 1234\u00a0\u00a05678\u2002\t9012"
    assert mask_aadhaar_numbers(uni_rep) == "Aadhaar: XXXX XXXX 9012"
    assert is_aadhaar_like("1234\u00a0\u00a05678\u2002\t9012") is True
    assert mask_aadhaar_field("XXXX  XXXX  9012") == "XXXX XXXX 9012"

    # Existing bank-account, policy, and Indian phone-number protections preserved
    assert mask_aadhaar_numbers("Account No: 4001  2345  6789") == "Account No: 4001  2345  6789"
    assert mask_aadhaar_numbers("Account No: 400123456789") == "Account No: 400123456789"
    assert mask_aadhaar_numbers("Policy No: POL-2026-1234-5678") == "Policy No: POL-2026-1234-5678"
    assert mask_aadhaar_numbers("Phone: +91 9876543210") == "Phone: +91 9876543210"
    assert mask_aadhaar_numbers("Mobile: +91-98765-43210") == "Mobile: +91-98765-43210"
    assert mask_aadhaar_numbers("Code 1234\n  5678\n  9012") == "Code 1234\n  5678\n  9012"
