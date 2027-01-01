"""
Offline tests for the Inspect OCR workflow:
- GET /api/documents/{document_id} (read-only inspection)
- POST /api/documents/{document_id}/ocr (explicit execution / retry)

Covers:
1. Successful OCR result retrieval by assigned staff & admin (without re-running OCR).
2. Document with no OCR runs yet (latest_ocr is None, ocr_runs_count == 0).
3. OCR execution failure (records FAILED status + error_message cleanly).
4. Missing document (404) and orphaned document with missing parent claim (404).
5. Unauthorized claimant access (403 on inspect and retry).
6. Unassigned staff access (403) vs assigned staff access (200).
7. Explicit OCR retry creates a new is_latest=True run while preserving history.
"""

from __future__ import annotations

import sys
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from models import OcrResult  # noqa: E402
from routes import documents as doc_routes  # noqa: E402
from services.ocr import OcrOutput  # noqa: E402
from tests.test_document_replacement_and_claim_match_offline import (  # noqa: E402
    _env,
    _seed_doc,
)
from tests.test_rbac_five_roles_offline import _hdr, _now  # noqa: E402


def test_inspect_ocr_retrieval_does_not_execute_ocr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, db = _env(tmp_path, monkeypatch, "Policy POL-1001 Death Certificate Sample")
    client = TestClient(app)
    doc = _seed_doc(
        db,
        claim=db.c1,
        uploader_id=db.u_clm1.id,
        filename="death_cert.pdf",
        sha="a" * 64,
        tmp_path=tmp_path,
    )
    db.query(OcrResult).filter(OcrResult.document_id == doc.id).delete()
    ocr = OcrResult(
        id=501,
        document_id=doc.id,
        engine_name="tesseract",
        ocr_status="COMPLETED",
        raw_text="Death Certificate\nPolicy No: POL-1001",
        cleaned_text="Death Certificate\nPolicy No: POL-1001",
        page_count=1,
        ocr_confidence=Decimal("92.50"),
        is_latest=True,
        processed_at=_now(),
    )
    doc.ocr_status = "COMPLETED"
    db.add(ocr)
    db.commit()

    called = {"ocr": False}

    def _fail_if_called(*_args, **_kwargs):
        called["ocr"] = True
        raise AssertionError("GET /api/documents/{id} must not execute OCR automatically")

    monkeypatch.setattr(doc_routes, "extract_text_from_document", _fail_if_called)

    # Assigned officer can inspect
    r_off = client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-off1"))
    assert r_off.status_code == 200
    body = r_off.json()
    assert body["document"]["id"] == doc.id
    assert body["document"]["ocr_status"] == "COMPLETED"
    assert body["latest_ocr"]["cleaned_text"] == "Death Certificate\nPolicy No: POL-1001"
    assert body["latest_ocr"]["ocr_confidence"] == 92.5
    assert body["ocr_runs_count"] == 1
    assert called["ocr"] is False

    # Admin can inspect
    r_adm = client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-admin"))
    assert r_adm.status_code == 200


def test_inspect_ocr_document_without_ocr_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, db = _env(tmp_path, monkeypatch, "Unused")
    client = TestClient(app)
    doc = _seed_doc(
        db,
        claim=db.c1,
        uploader_id=db.u_clm1.id,
        filename="pending_scan.pdf",
        sha="b" * 64,
        tmp_path=tmp_path,
    )
    db.query(OcrResult).filter(OcrResult.document_id == doc.id).delete()
    doc.ocr_status = "PENDING"
    db.commit()

    res = client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-admin"))
    assert res.status_code == 200
    body = res.json()
    assert body["document"]["ocr_status"] == "PENDING"
    assert body["latest_ocr"] is None
    assert body["ocr_runs_count"] == 0
    assert body["extracted_fields"] == []


def test_inspect_ocr_missing_and_orphaned_documents_return_404(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, db = _env(tmp_path, monkeypatch, "Unused")
    client = TestClient(app)

    r_missing = client.get("/api/documents/999999", headers=_hdr("tok-admin"))
    assert r_missing.status_code == 404
    assert "Document not found" in r_missing.json()["detail"]

    doc = _seed_doc(
        db,
        claim=db.c1,
        uploader_id=db.u_clm1.id,
        filename="orphan.pdf",
        sha="c" * 64,
        tmp_path=tmp_path,
    )
    doc.claim = None
    db.commit()
    r_orphan = client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-admin"))
    assert r_orphan.status_code == 404
    assert "Parent claim not found" in r_orphan.json()["detail"]


def test_inspect_ocr_authorization_claimant_and_unassigned_staff_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, db = _env(tmp_path, monkeypatch, "Unused")
    client = TestClient(app)
    doc = _seed_doc(
        db,
        claim=db.c1,
        uploader_id=db.u_clm1.id,
        filename="protected.pdf",
        sha="d" * 64,
        tmp_path=tmp_path,
    )

    # Claimant blocked on both inspect and OCR retry
    assert client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-clm1")).status_code == 403
    assert client.post(f"/api/documents/{doc.id}/ocr", headers=_hdr("tok-clm1")).status_code == 403

    # Unassigned officer blocked on both
    assert client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-off2")).status_code == 403
    assert client.post(f"/api/documents/{doc.id}/ocr", headers=_hdr("tok-off2")).status_code == 403

    # Assigned verifier allowed to inspect
    assert client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-ver1")).status_code == 200


def test_ocr_retry_failure_and_success_preserve_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, db = _env(tmp_path, monkeypatch, "Initial")
    client = TestClient(app)
    doc = _seed_doc(
        db,
        claim=db.c1,
        uploader_id=db.u_clm1.id,
        filename="retry_target.pdf",
        sha="e" * 64,
        tmp_path=tmp_path,
    )

    db.query(OcrResult).filter(OcrResult.document_id == doc.id).delete()
    doc.ocr_status = "PENDING"
    db.commit()

    # 1. Simulate OCR execution failure
    def _fail_ocr(_path: str, _ext: str) -> OcrOutput:
        return OcrOutput(
            ocr_status="FAILED",
            raw_text="",
            cleaned_text="",
            ocr_confidence=None,
            page_count=1,
            processed_image_path=None,
            processing_time_ms=12,
            error_message="Stored document file was not found on disk.",
        )

    monkeypatch.setattr(doc_routes, "extract_text_from_document", _fail_ocr)
    r_fail = client.post(f"/api/documents/{doc.id}/ocr", headers=_hdr("tok-off1"))
    assert r_fail.status_code == 200
    assert r_fail.json()["ocr_status"] == "FAILED"
    assert "not found on disk" in r_fail.json()["error_message"]

    detail_fail = client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-off1")).json()
    assert detail_fail["ocr_runs_count"] == 1
    assert detail_fail["latest_ocr"]["ocr_status"] == "FAILED"
    assert "not found on disk" in detail_fail["latest_ocr"]["error_message"]

    # 2. Simulate successful OCR retry
    def _ok_ocr(_path: str, _ext: str) -> OcrOutput:
        return OcrOutput(
            ocr_status="COMPLETED",
            raw_text="Policy Number: POL-1001\nClaimant Name: Alice",
            cleaned_text="Policy Number: POL-1001\nClaimant Name: Alice",
            ocr_confidence=Decimal("88.00"),
            page_count=1,
            processed_image_path=None,
            processing_time_ms=45,
            error_message=None,
        )

    monkeypatch.setattr(doc_routes, "extract_text_from_document", _ok_ocr)
    r_ok = client.post(f"/api/documents/{doc.id}/ocr", headers=_hdr("tok-off1"))
    assert r_ok.status_code == 200
    assert r_ok.json()["ocr_status"] == "COMPLETED"

    detail_ok = client.get(f"/api/documents/{doc.id}", headers=_hdr("tok-off1")).json()
    assert detail_ok["ocr_runs_count"] == 2
    assert detail_ok["latest_ocr"]["ocr_status"] == "COMPLETED"
    assert detail_ok["latest_ocr"]["ocr_confidence"] == 88.0
    assert "POL-1001" in detail_ok["latest_ocr"]["cleaned_text"]
