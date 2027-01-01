"""
Offline tests for Indian mobile phone validation on NomineeCreate, NomineeUpdate,
POST /api/nominees, and PATCH /api/nominees/{nominee_id}.

Uses synthetic phone numbers only.
"""

from __future__ import annotations

import sys
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as main_module  # noqa: E402
from database import get_db  # noqa: E402
from models import Nominee  # noqa: E402
from schemas import NomineeCreate, NomineeUpdate  # noqa: E402
from services import firebase_auth  # noqa: E402
from tests.test_rbac_five_roles_offline import _DB, _hdr, _now  # noqa: E402

ERROR_MSG = "Enter a valid 10-digit Indian mobile number."


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("9876543210", "9876543210"),
        ("6123456789", "6123456789"),
        ("7000011111", "7000011111"),
        ("8999900000", "8999900000"),
        ("+919876543210", "9876543210"),
        ("+91 98765 43210", "9876543210"),
        ("+91-98765-43210", "9876543210"),
        ("919876543210", "9876543210"),
        ("91 98765-43210", "9876543210"),
        ("98765 43210", "9876543210"),
        ("98765-43210", "9876543210"),
        ("  +91  98765 - 43210  ", "9876543210"),
        (None, None),
        ("", None),
        ("   ", None),
    ],
)
def test_nominee_phone_valid_and_normalized(raw: str | None, expected: str | None):
    created = NomineeCreate(
        policy_id=1,
        full_name="Test Nominee",
        relationship_to_insured="Spouse",
        share_percentage=Decimal("50.00"),
        phone=raw,
    )
    assert created.phone == expected

    updated = NomineeUpdate(phone=raw)
    assert updated.phone == expected


@pytest.mark.parametrize(
    "bad_phone",
    [
        "98765432101",        # 11 digits
        "12345678901",        # 11 digits starting with 1
        "987654321",          # 9 digits
        "5876543210",         # starts with 5
        "4876543210",         # starts with 4
        "3876543210",         # starts with 3
        "2876543210",         # starts with 2
        "1876543210",         # starts with 1
        "+1 9876543210",      # non-India country code
        "+91 5876543210",     # +91 with invalid starting digit
        "91 98765432101",     # 13 digits with 91 prefix
        "98765abc10",         # alphabetic characters
        "phone number",       # text
        "98765/43210",        # unsupported separator
        "++919876543210",     # duplicate plus
        "98765+43210",        # plus in middle
    ],
)
def test_nominee_phone_rejects_invalid_values(bad_phone: str):
    with pytest.raises(ValidationError) as exc_create:
        NomineeCreate(
            policy_id=1,
            full_name="Test Nominee",
            relationship_to_insured="Spouse",
            share_percentage=Decimal("50.00"),
            phone=bad_phone,
        )
    assert ERROR_MSG in str(exc_create.value)

    with pytest.raises(ValidationError) as exc_update:
        NomineeUpdate(phone=bad_phone)
    assert ERROR_MSG in str(exc_update.value)


def test_nominee_post_and_patch_endpoints_enforce_indian_mobile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    db = _DB(tmp_path)
    monkeypatch.setattr(
        firebase_auth,
        "verify_firebase_token",
        lambda token: {"uid": token, "email": f"{token}@t.io"},
    )
    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    try:
        with TestClient(app) as client:
            # POST rejects 11-digit phone with 422
            bad_post = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "full_name": "Demo Nominee",
                    "relationship_to_insured": "Spouse",
                    "share_percentage": 50,
                    "phone": "98765432101",
                },
            )
            assert bad_post.status_code == 422
            assert ERROR_MSG in bad_post.text

            # POST normalizes +91 formatted valid number to 10 digits
            ok_post = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "full_name": "Demo Nominee",
                    "relationship_to_insured": "Spouse",
                    "share_percentage": 50,
                    "phone": "+91 98765-43210",
                },
            )
            assert ok_post.status_code == 201, ok_post.text
            assert ok_post.json()["phone"] == "9876543210"
            nom_id = ok_post.json()["id"]

            # PATCH rejects 11-digit phone with 422
            bad_patch = client.patch(
                f"/api/nominees/{nom_id}",
                headers=_hdr("tok-admin"),
                json={"phone": "98765432101"},
            )
            assert bad_patch.status_code == 422
            assert ERROR_MSG in bad_patch.text

            # PATCH normalizes valid 91-prefixed number to 10 digits
            ok_patch = client.patch(
                f"/api/nominees/{nom_id}",
                headers=_hdr("tok-admin"),
                json={"phone": "91 81234-56789"},
            )
            assert ok_patch.status_code == 200, ok_patch.text
            assert ok_patch.json()["phone"] == "8123456789"

            # PATCH accepts blank optional phone -> None
            clear_patch = client.patch(
                f"/api/nominees/{nom_id}",
                headers=_hdr("tok-admin"),
                json={"phone": "   "},
            )
            assert clear_patch.status_code == 200, clear_patch.text
            assert clear_patch.json()["phone"] is None

            # Confirm no invalid record leaked into DB
            saved = next(n for n in db.store[Nominee] if n.id == nom_id)
            assert saved.phone is None
    finally:
        app.dependency_overrides.clear()
