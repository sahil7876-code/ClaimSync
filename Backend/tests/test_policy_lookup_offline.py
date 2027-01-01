"""
Offline tests for secure CLAIMANT-only policy lookup (GET /api/policies/lookup)
and masking helpers (mask_person_name, mask_phone_number).

Uses synthetic data only.
"""

from __future__ import annotations

import sys
from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as main_module  # noqa: E402
from database import get_db  # noqa: E402
from models import Nominee, Policy, Policyholder, Role, User, utc_now  # noqa: E402
from routes import policies as policies_routes  # noqa: E402
from services import firebase_auth  # noqa: E402
from tests.test_policy_linking_offline import LinkDB  # noqa: E402
from utils.pii import mask_person_name, mask_phone_number  # noqa: E402


def _setup_lookup_env(monkeypatch: pytest.MonkeyPatch):
    policies_routes.reset_policy_lookup_rate_limit()
    now = utc_now()
    r_super = Role(id=5, role_code="SUPER_ADMIN", role_name="Super Admin")
    r_admin = Role(id=1, role_code="ADMIN", role_name="Admin")
    r_officer = Role(id=2, role_code="CLAIMS_OFFICER", role_name="Claims Officer")
    r_verifier = Role(id=3, role_code="VERIFIER", role_name="Verifier")
    r_claimant = Role(id=4, role_code="CLAIMANT", role_name="Claimant")

    u_c1 = User(id=1, firebase_uid="u-c1", email="c1@example.com", full_name="C One", role_id=4, role=r_claimant, is_active=True, created_at=now, updated_at=now)
    u_c2 = User(id=2, firebase_uid="u-c2", email="c2@example.com", full_name="C Two", role_id=4, role=r_claimant, is_active=True, created_at=now, updated_at=now)
    u_admin = User(id=3, firebase_uid="u-admin", email="adm@example.com", full_name="Adm", role_id=1, role=r_admin, is_active=True, created_at=now, updated_at=now)
    u_super = User(id=4, firebase_uid="u-super", email="sup@example.com", full_name="Sup", role_id=5, role=r_super, is_active=True, created_at=now, updated_at=now)
    u_officer = User(id=5, firebase_uid="u-off", email="off@example.com", full_name="Off", role_id=2, role=r_officer, is_active=True, created_at=now, updated_at=now)
    u_verifier = User(id=6, firebase_uid="u-ver", email="ver@example.com", full_name="Ver", role_id=3, role=r_verifier, is_active=True, created_at=now, updated_at=now)

    ph_unlinked = Policyholder(
        id=10,
        holder_code="PH-10",
        user_id=None,
        full_name="Asha Patel",
        date_of_birth=date(1985, 5, 20),
        phone="+91 98765-43210",
        email="asha.secret@example.com",
        address="123 Private Street, Pune",
        kyc_status="VERIFIED",
        created_at=now,
        updated_at=now,
    )
    ph_linked = Policyholder(
        id=11,
        holder_code="PH-11",
        user_id=u_c2.id,
        full_name="Vikram Nair",
        date_of_birth=date(1979, 11, 4),
        phone="9123456789",
        email="vikram.secret@example.com",
        kyc_status="VERIFIED",
        created_at=now,
        updated_at=now,
    )
    ph_incomplete = Policyholder(
        id=12,
        holder_code="PH-12",
        user_id=None,
        full_name="No Dob Holder",
        date_of_birth=None,
        phone="9000000001",
        kyc_status="PENDING",
        created_at=now,
        updated_at=now,
    )

    p1 = Policy(
        id=100,
        policy_number="CS-LIC-2027-100",
        policyholder_id=10,
        policyholder=ph_unlinked,
        plan_name="Jeevan Shield Plus",
        policy_type="Term Life Plan",
        sum_assured=Decimal("2500000.00"),
        premium_amount=Decimal("18000.00"),
        start_date=date(2022, 1, 1),
        status="ACTIVE",
        created_at=now,
        updated_at=now,
    )
    p2 = Policy(
        id=101,
        policy_number="CS-LIC-2027-101",
        policyholder_id=11,
        policyholder=ph_linked,
        plan_name="Secure Future Endowment",
        policy_type="Endowment Plan",
        sum_assured=Decimal("1000000.00"),
        start_date=date(2021, 6, 1),
        status="ACTIVE",
        created_at=now,
        updated_at=now,
    )
    p3 = Policy(
        id=102,
        policy_number="CS-LIC-2027-102",
        policyholder_id=12,
        policyholder=ph_incomplete,
        plan_name="Incomplete Plan",
        policy_type="Whole Life Plan",
        sum_assured=Decimal("500000.00"),
        start_date=date(2020, 1, 1),
        status="ACTIVE",
        created_at=now,
        updated_at=now,
    )
    nom1 = Nominee(
        id=300,
        policy_id=100,
        user_id=None,
        full_name="Rohan Patel",
        relationship_to_insured="Spouse",
        phone="9988776655",
        share_percentage=Decimal("100.00"),
        is_primary=True,
        created_at=now,
        updated_at=now,
    )

    db = LinkDB()
    db.roles = [r_super, r_admin, r_officer, r_verifier, r_claimant]
    db.users = [u_c1, u_c2, u_admin, u_super, u_officer, u_verifier]
    db.policyholders = [ph_unlinked, ph_linked, ph_incomplete]
    db.policies = [p1, p2, p3]
    db.nominees = [nom1]

    tokens = {
        "c1": {"uid": "u-c1", "email": "c1@example.com"},
        "c2": {"uid": "u-c2", "email": "c2@example.com"},
        "adm": {"uid": "u-admin", "email": "adm@example.com"},
        "sup": {"uid": "u-super", "email": "sup@example.com"},
        "off": {"uid": "u-off", "email": "off@example.com"},
        "ver": {"uid": "u-ver", "email": "ver@example.com"},
    }
    monkeypatch.setattr(firebase_auth, "verify_firebase_token", lambda t: tokens[t])
    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    return app, db


def test_masking_helpers():
    assert mask_person_name("Asha Patel") == "A*** P****"
    assert mask_person_name("R. K. Sharma") == "*. *. S*****"
    assert mask_person_name("Om") == "O**"
    assert mask_person_name("Subramanian") == "S*****"
    assert mask_person_name("   ") is None
    assert mask_person_name(None) is None

    assert mask_phone_number("9876543210") == "XXXXXX3210"
    assert mask_phone_number("+91 98765-43210") == "XXXXXX3210"
    assert mask_phone_number("919876543210") == "XXXXXX3210"
    assert mask_phone_number("  ") is None
    assert mask_phone_number(None) is None


def test_policy_lookup_safe_fields_and_masking(monkeypatch: pytest.MonkeyPatch):
    app, _db = _setup_lookup_env(monkeypatch)
    try:
        with TestClient(app) as client:
            r = client.get(
                "/api/policies/lookup",
                params={"policy_number": "  cs-lic-2027-100  "},
                headers={"Authorization": "Bearer c1"},
            )
            assert r.status_code == 200, r.text
            body = r.json()
            assert set(body.keys()) == {
                "found",
                "policy_number",
                "plan_name",
                "policy_type",
                "status",
                "policyholder_name_masked",
                "phone_masked",
            }
            assert body == {
                "found": True,
                "policy_number": "CS-LIC-2027-100",
                "plan_name": "Jeevan Shield Plus",
                "policy_type": "Term Life Plan",
                "status": "ACTIVE",
                "policyholder_name_masked": "A*** P****",
                "phone_masked": "XXXXXX3210",
            }
            # Ensure sensitive fields are completely absent
            raw = r.text
            for forbidden in (
                "Asha Patel",
                "9876543210",
                "98765-43210",
                "1985-05-20",
                "asha.secret@example.com",
                "123 Private Street",
                "2500000",
                "18000",
                "PH-10",
                "date_of_birth",
                "user_id",
                "is_linked",
                "has_account",
            ):
                assert forbidden not in raw

            # Already-linked policy exposes the exact same schema (never leaks account existence)
            r_linked = client.get(
                "/api/policies/lookup",
                params={"policy_number": "CS-LIC-2027-101"},
                headers={"Authorization": "Bearer c1"},
            )
            assert r_linked.status_code == 200
            assert set(r_linked.json().keys()) == set(body.keys())
            assert r_linked.json()["policyholder_name_masked"] == "V***** N***"
            assert r_linked.json()["phone_masked"] == "XXXXXX6789"
    finally:
        app.dependency_overrides.clear()
        policies_routes.reset_policy_lookup_rate_limit()


def test_policy_lookup_generic_errors_and_authorization(monkeypatch: pytest.MonkeyPatch):
    app, _db = _setup_lookup_env(monkeypatch)
    try:
        with TestClient(app) as client:
            # Unauthenticated -> 401
            assert (
                client.get("/api/policies/lookup", params={"policy_number": "CS-LIC-2027-100"}).status_code
                == 401
            )

            # Non-CLAIMANT roles -> 403
            for tok in ("adm", "sup", "off", "ver"):
                res = client.get(
                    "/api/policies/lookup",
                    params={"policy_number": "CS-LIC-2027-100"},
                    headers={"Authorization": f"Bearer {tok}"},
                )
                assert res.status_code == 403, (tok, res.text)

            # Malformed / too short policy number -> 400
            for bad_num in ("AB", "POL BAD!", "A" * 65):
                res = client.get(
                    "/api/policies/lookup",
                    params={"policy_number": bad_num},
                    headers={"Authorization": "Bearer c1"},
                )
                assert res.status_code == 400, (bad_num, res.text)

            # Nonexistent and incomplete policies return IDENTICAL generic 404
            r_miss = client.get(
                "/api/policies/lookup",
                params={"policy_number": "CS-DOES-NOT-EXIST"},
                headers={"Authorization": "Bearer c1"},
            )
            r_incomplete = client.get(
                "/api/policies/lookup",
                params={"policy_number": "CS-LIC-2027-102"},
                headers={"Authorization": "Bearer c1"},
            )
            assert r_miss.status_code == 404
            assert r_incomplete.status_code == 404
            assert r_miss.json()["detail"] == r_incomplete.json()["detail"]
    finally:
        app.dependency_overrides.clear()
        policies_routes.reset_policy_lookup_rate_limit()


def test_policy_lookup_rate_limiting_per_user(monkeypatch: pytest.MonkeyPatch):
    app, _db = _setup_lookup_env(monkeypatch)
    try:
        with TestClient(app) as client:
            for _ in range(policies_routes._LOOKUP_RATE_LIMIT):
                res = client.get(
                    "/api/policies/lookup",
                    params={"policy_number": "CS-MISSING-1"},
                    headers={"Authorization": "Bearer c1"},
                )
                assert res.status_code == 404

            blocked = client.get(
                "/api/policies/lookup",
                params={"policy_number": "CS-LIC-2027-100"},
                headers={"Authorization": "Bearer c1"},
            )
            assert blocked.status_code == 429
            assert blocked.headers.get("Retry-After")

            # Another claimant is unaffected by c1's rate limit
            other = client.get(
                "/api/policies/lookup",
                params={"policy_number": "CS-LIC-2027-100"},
                headers={"Authorization": "Bearer c2"},
            )
            assert other.status_code == 200
    finally:
        app.dependency_overrides.clear()
        policies_routes.reset_policy_lookup_rate_limit()


def test_policy_link_still_independently_verifies_identity_after_lookup(
    monkeypatch: pytest.MonkeyPatch,
):
    app, db = _setup_lookup_env(monkeypatch)
    try:
        with TestClient(app) as client:
            # Lookup succeeds
            lk = client.get(
                "/api/policies/lookup",
                params={"policy_number": "CS-LIC-2027-100"},
                headers={"Authorization": "Bearer c1"},
            )
            assert lk.status_code == 200

            # Masked values from lookup CANNOT satisfy verification
            bad_link = client.post(
                "/api/policies/link",
                headers={"Authorization": "Bearer c1"},
                json={
                    "link_type": "POLICYHOLDER",
                    "policy_number": "CS-LIC-2027-100",
                    "policyholder_name": lk.json()["policyholder_name_masked"],
                    "date_of_birth": "1985-05-20",
                    "phone": lk.json()["phone_masked"],
                },
            )
            assert bad_link.status_code == 400
            assert db.policyholders[0].user_id is None

            # Wrong DOB fails even with correct name and phone
            bad_dob = client.post(
                "/api/policies/link",
                headers={"Authorization": "Bearer c1"},
                json={
                    "link_type": "POLICYHOLDER",
                    "policy_number": "CS-LIC-2027-100",
                    "policyholder_name": "Asha Patel",
                    "date_of_birth": "1985-05-21",
                    "phone": "9876543210",
                },
            )
            assert bad_dob.status_code == 400
            assert db.policyholders[0].user_id is None

            # Nominee linking continues to work independently
            nom_ok = client.post(
                "/api/policies/link",
                headers={"Authorization": "Bearer c1"},
                json={
                    "link_type": "NOMINEE",
                    "policy_number": "CS-LIC-2027-100",
                    "policyholder_name": "Asha Patel",
                    "date_of_birth": "1985-05-20",
                    "phone": "9876543210",
                    "nominee_name": "Rohan Patel",
                    "nominee_phone": "9988776655",
                },
            )
            assert nom_ok.status_code == 200, nom_ok.text
            assert nom_ok.json()["relationship"] == "NOMINEE"
            assert db.nominees[0].user_id == 1
            assert db.policyholders[0].user_id is None
    finally:
        app.dependency_overrides.clear()
        policies_routes.reset_policy_lookup_rate_limit()
