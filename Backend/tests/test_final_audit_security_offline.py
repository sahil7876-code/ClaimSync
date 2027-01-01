"""
Final Security Audit Offline Regression Tests (Phase 2).

Verifies:
- `allow_public_registration` setting: blocks NEW registration (403 + audit event),
  allows EXISTING active user sync (200), blocks INACTIVE user sync (403),
  defaults safely to True when missing, fails safely with 503 when invalid/unreadable.
- `max_upload_size_mb` setting: enforces configured MB limit on /api/documents/upload (413),
  ignores bool/invalid/out-of-range/unreadable DB values and falls back to env/default.
- Raw verification result endpoints (`/api/claims/{id}/verification` and `/api/verification/{id}`)
  reject CLAIMANT (403) and unassigned staff (403), allow assigned staff and admins (200).
- `GET /api/documents/{id}` masks `analysis.matched_document_id` across inaccessible claims.
- `POST /api/documents/{id}/ocr` and `POST /api/verification/run` reject unassigned staff & claimants.
- `PUT /api/settings` rejects booleans for integer settings, non-booleans for boolean settings,
  out-of-range values (400), and ADMIN modifying SYSTEM settings (403).
"""

from __future__ import annotations

import io
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as main_module  # noqa: E402
from database import get_db  # noqa: E402
from models import AuditLog, DocumentAnalysis, SystemSetting  # noqa: E402
from services import firebase_auth  # noqa: E402
from tests.test_rbac_five_roles_offline import _DB, _hdr, _now  # noqa: E402
from utils import file_handler  # noqa: E402


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db = _DB(tmp_path)
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path))
    monkeypatch.setattr(
        firebase_auth,
        "verify_firebase_token",
        lambda token: {"uid": token, "email": f"{token}@t.io", "name": token},
    )
    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as client:
        yield client, db, tmp_path
    app.dependency_overrides.clear()


def test_allow_public_registration_disabled_blocks_new_but_allows_existing_active(env):
    client, db, _ = env
    db.store[SystemSetting].append(
        SystemSetting(
            key="allow_public_registration",
            value=False,
            scope="SYSTEM",
            updated_by_user_id=1,
            updated_at=_now(),
        )
    )

    # New user must be blocked with 403 and logged in AuditLog
    new_res = client.post(
        "/api/auth/register",
        headers=_hdr("tok-brand-new"),
        json={"email": "tok-brand-new@t.io", "first_name": "New", "last_name": "User"},
    )
    assert new_res.status_code == 403
    assert "disabled" in new_res.json()["detail"].lower()
    assert all(u.firebase_uid != "tok-brand-new" for u in db.store[type(db.u_clm1)])
    assert any(a.event_type == "REGISTRATION_BLOCKED" for a in db.store[AuditLog])

    # Existing active user must still be allowed to sync (200)
    existing_res = client.post(
        "/api/auth/register",
        headers=_hdr("tok-clm1"),
        json={"email": "clm1@t.io", "first_name": "C", "last_name": "1"},
    )
    assert existing_res.status_code == 200
    assert existing_res.json()["role_code"] == "CLAIMANT"


def test_inactive_existing_user_rejected_on_register_sync(env):
    client, _, _ = env
    res = client.post(
        "/api/auth/register",
        headers=_hdr("tok-inactive"),
        json={"email": "off@t.io", "first_name": "I", "last_name": "N"},
    )
    assert res.status_code == 403
    assert "inactive" in res.json()["detail"].lower()


def test_allow_public_registration_defaults_true_and_fails_safe_on_invalid_or_error(env):
    client, db, _ = env
    # Missing setting -> defaults safely to True (new user created with CLAIMANT)
    ok_res = client.post(
        "/api/auth/register",
        headers=_hdr("tok-default-ok"),
        json={"email": "tok-default-ok@t.io", "first_name": "Def", "last_name": "Ok"},
    )
    assert ok_res.status_code == 201
    assert ok_res.json()["role_code"] == "CLAIMANT"

    # Invalid non-boolean setting -> fails closed with 503
    db.store[SystemSetting].append(
        SystemSetting(
            key="allow_public_registration",
            value="yes",
            scope="SYSTEM",
            updated_by_user_id=1,
            updated_at=_now(),
        )
    )
    bad_type_res = client.post(
        "/api/auth/register",
        headers=_hdr("tok-bad-type"),
        json={"email": "tok-bad-type@t.io", "first_name": "Bad", "last_name": "Type"},
    )
    assert bad_type_res.status_code == 503

    # Database read error -> fails closed with 503
    class _BrokenSettingDB(_DB):
        def query(self, *entities: Any):
            if entities and entities[0] is SystemSetting:
                raise RuntimeError("db read failed")
            return super().query(*entities)

    broken_db = _BrokenSettingDB(db.d1.claim.policy.policyholder and Path(file_handler.get_upload_dir()))
    broken_app = main_module.create_app()
    broken_app.dependency_overrides[get_db] = lambda: broken_db
    with TestClient(broken_app) as broken_client:
        err_res = broken_client.post(
            "/api/auth/register",
            headers=_hdr("tok-db-err"),
            json={"email": "tok-db-err@t.io", "first_name": "Err", "last_name": "Case"},
        )
    assert err_res.status_code == 503


def test_max_upload_size_mb_setting_enforced_and_fallback_safe(env, monkeypatch: pytest.MonkeyPatch):
    client, db, _ = env
    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "10")

    # Configure max_upload_size_mb = 1 MB
    db.store[SystemSetting].append(
        SystemSetting(
            key="max_upload_size_mb",
            value=1,
            scope="SYSTEM",
            updated_by_user_id=1,
            updated_at=_now(),
        )
    )
    oversized_pdf = b"%PDF-1.4\n" + (b"0" * (1024 * 1024 + 100))
    res = client.post(
        "/api/documents/upload",
        headers=_hdr("tok-clm1"),
        data={"claim_id": "CLM-1", "run_ocr": "false"},
        files={"file": ("big.pdf", io.BytesIO(oversized_pdf), "application/pdf")},
    )
    assert res.status_code == 413
    assert "1 MB" in res.json()["detail"]

    # Frontend-supplied max_upload_size_mb field cannot bypass limit
    bypass_res = client.post(
        "/api/documents/upload",
        headers=_hdr("tok-clm1"),
        data={"claim_id": "CLM-1", "run_ocr": "false", "max_upload_size_mb": "50"},
        files={"file": ("big.pdf", io.BytesIO(oversized_pdf), "application/pdf")},
    )
    assert bypass_res.status_code == 413

    # Invalid/bool/out-of-range settings fall back safely to env default (10 MB)
    for bad_val in (True, False, 0, -5, 999, "invalid"):
        db.store[SystemSetting] = [
            SystemSetting(
                key="max_upload_size_mb",
                value=bad_val,
                scope="SYSTEM",
                updated_by_user_id=1,
                updated_at=_now(),
            )
        ]
        assert file_handler.get_max_upload_bytes(db=db) == 10 * 1024 * 1024

    # DB read exception falls back safely to env default (10 MB)
    class _ErrDB:
        def query(self, *_args: Any):
            raise RuntimeError("boom")

    assert file_handler.get_max_upload_bytes(db=_ErrDB()) == 10 * 1024 * 1024  # type: ignore[arg-type]


def test_raw_verification_endpoints_block_claimants_and_unassigned_staff(env):
    client, _, _ = env
    for path in ("/api/claims/CLM-1/verification", "/api/verification/CLM-1"):
        # Claimant (even own claim) cannot read raw internal verification results
        assert client.get(path, headers=_hdr("tok-clm1")).status_code == 403
        # Other claimant blocked
        assert client.get(path, headers=_hdr("tok-clm2")).status_code == 403
        # Unassigned officer & verifier blocked
        assert client.get(path, headers=_hdr("tok-off2")).status_code == 403
        assert client.get(path, headers=_hdr("tok-ver2")).status_code == 403
        # Unknown role blocked
        assert client.get(path, headers=_hdr("tok-bogus")).status_code == 403
        # Assigned officer, assigned verifier, admin, super_admin allowed
        assert client.get(path, headers=_hdr("tok-off1")).status_code == 200
        assert client.get(path, headers=_hdr("tok-ver1")).status_code == 200
        assert client.get(path, headers=_hdr("tok-admin")).status_code == 200
        assert client.get(path, headers=_hdr("tok-super")).status_code == 200


def test_document_detail_masks_foreign_matched_document_id(env):
    client, db, _ = env
    # d1 (claim 501, assigned to off1/ver1) marked as duplicate matching d2 (claim 502, off2/ver2)
    db.d1.analysis = DocumentAnalysis(
        id=1,
        document_id=db.d1.id,
        analysis_status="COMPLETED",
        classification_method="RULE",
        classification_confidence=95,
        is_exact_duplicate=True,
        is_near_duplicate=False,
        matched_document_id=db.d2.id,
        is_suspicious=True,
        suspicious_flags=["Exact duplicate"],
        missing_required_fields=[],
        summary="Duplicate match",
        analyzed_at=_now(),
    )

    # Assigned verifier cannot see foreign document ID 902
    ver_res = client.get(f"/api/documents/{db.d1.id}", headers=_hdr("tok-ver1"))
    assert ver_res.status_code == 200
    assert ver_res.json()["analysis"]["matched_document_id"] is None

    # Admin can see the real matched_document_id 902
    adm_res = client.get(f"/api/documents/{db.d1.id}", headers=_hdr("tok-admin"))
    assert adm_res.status_code == 200
    assert adm_res.json()["analysis"]["matched_document_id"] == db.d2.id


def test_ocr_and_verification_run_enforce_assignment(env):
    client, db, _ = env
    # OCR rerun: unassigned officer/verifier and claimant blocked
    assert client.post(f"/api/documents/{db.d1.id}/ocr", headers=_hdr("tok-clm1")).status_code == 403
    assert client.post(f"/api/documents/{db.d1.id}/ocr", headers=_hdr("tok-off2")).status_code == 403
    assert client.post(f"/api/documents/{db.d1.id}/ocr", headers=_hdr("tok-ver2")).status_code == 403

    # Verification run: unassigned officer/verifier and claimant blocked
    assert client.post("/api/verification/run", headers=_hdr("tok-clm1"), json={"claim_id": "CLM-1"}).status_code == 403
    assert client.post("/api/verification/run", headers=_hdr("tok-off2"), json={"claim_id": "CLM-1"}).status_code == 403
    assert client.post("/api/verification/run", headers=_hdr("tok-ver2"), json={"claim_id": "CLM-1"}).status_code == 403


def test_settings_validation_rejects_booleans_for_ints_and_non_bools_for_bools(env):
    client, _, _ = env
    # Boolean rejected for top-level integer settings
    assert client.put("/api/settings", headers=_hdr("tok-super"), json={"ocr_confidence_threshold": True}).status_code == 400
    assert client.put("/api/settings", headers=_hdr("tok-super"), json={"auto_followup_days": False}).status_code == 400
    # Boolean rejected for structured max_upload_size_mb
    assert client.put(
        "/api/settings",
        headers=_hdr("tok-super"),
        json={"settings": [{"key": "max_upload_size_mb", "value": True, "scope": "SYSTEM"}]},
    ).status_code == 400
    # Non-boolean rejected for allow_public_registration / enforce_token_revocation
    for key in ("allow_public_registration", "enforce_token_revocation"):
        assert client.put(
            "/api/settings",
            headers=_hdr("tok-super"),
            json={"settings": [{"key": key, "value": "false", "scope": "SYSTEM"}]},
        ).status_code == 400
    # ADMIN cannot update SYSTEM settings even with valid types
    assert client.put(
        "/api/settings",
        headers=_hdr("tok-admin"),
        json={"settings": [{"key": "allow_public_registration", "value": False, "scope": "SYSTEM"}]},
    ).status_code == 403
    assert client.put(
        "/api/settings",
        headers=_hdr("tok-admin"),
        json={"settings": [{"key": "max_upload_size_mb", "value": 5, "scope": "SYSTEM"}]},
    ).status_code == 403
