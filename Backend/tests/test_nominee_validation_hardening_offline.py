"""
Comprehensive offline tests for hardened Nominee validation across:
- NomineeCreate & NomineeUpdate Pydantic schemas
- POST /api/nominees and PATCH /api/nominees/{id} (verifies PUT is removed)
- Phone, Email, Name, Relationship, Share Percentage (bounds, 2-decimal precision,
  combined <= 100%), Primary Nominee uniqueness (no silent demotion/replacement),
  Policy checks, Linked Claimant checks, IntegrityError rollback handling,
  and concurrent row-locked transaction safety.

Uses synthetic data only.
"""

from __future__ import annotations

import sys
import threading
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as main_module  # noqa: E402
from database import get_db  # noqa: E402
from models import Nominee, Policy  # noqa: E402
from schemas import NomineeCreate, NomineeUpdate  # noqa: E402
from services import firebase_auth  # noqa: E402
from tests.test_rbac_five_roles_offline import _DB, _Q, _hdr, _now  # noqa: E402


class _NomineeQ(_Q):
    """Extend _Q stub to support func.sum(Nominee.share_percentage) & locking."""

    def _source_rows(self) -> list[Any]:
        target = self.entities[0]
        if "sum(" in str(target).lower():
            return list(self.session.store.get(Nominee, []))
        return super()._source_rows()

    def scalar(self) -> Any:
        ent = self.entities[0]
        if "sum(" in str(ent).lower():
            return sum(
                (Decimal(str(r.share_percentage)) for r in self._filtered()),
                Decimal("0.00"),
            )
        return super().scalar()


class _NomineeDB(_DB):
    def __init__(self, tmp_path: Path):
        super().__init__(tmp_path)
        self._lock = threading.Lock()
        self.rollback_calls = 0

    def rollback(self) -> None:
        self.rollback_calls += 1

    def query(self, *entities: Any) -> _NomineeQ:
        return _NomineeQ(self, entities)


def _client_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db = _NomineeDB(tmp_path)
    monkeypatch.setattr(
        firebase_auth,
        "verify_firebase_token",
        lambda token: {"uid": token, "email": f"{token}@t.io"},
    )
    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    return app, db


# ---------------------------------------------------------------------------
# Email validation
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Nominee.User@Example.COM", "Nominee.User@Example.COM"),
        ("  user+tag@example.co.in  ", "user+tag@example.co.in"),
        (None, None),
        ("", None),
        ("   ", None),
    ],
)
def test_nominee_email_valid_and_optional(raw: str | None, expected: str | None):
    c = NomineeCreate(
        policy_id=1,
        full_name="Ananya Deshmukh",
        relationship_to_insured="Spouse",
        share_percentage=Decimal("50.00"),
        email=raw,
    )
    assert c.email == expected
    assert NomineeUpdate(email=raw).email == expected


@pytest.mark.parametrize(
    "bad_email",
    [
        "not-an-email",
        "missing@domain",
        "bad..dots@example.com",
        ".leading@example.com",
        "trailing.@example.com",
        "user name@example.com",
        "a@b.c",
        "@example.com",
    ],
)
def test_nominee_email_rejects_malformed(bad_email: str):
    with pytest.raises(ValidationError):
        NomineeCreate(
            policy_id=1,
            full_name="Ananya Deshmukh",
            relationship_to_insured="Spouse",
            share_percentage=Decimal("50.00"),
            email=bad_email,
        )
    with pytest.raises(ValidationError):
        NomineeUpdate(email=bad_email)


# ---------------------------------------------------------------------------
# Name validation
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("  Ananya Deshmukh  ", "Ananya Deshmukh"),
        ("R. K. Sharma", "R. K. Sharma"),
        ("Mary O'Brien", "Mary O'Brien"),
        ("Asha-Lata Rao", "Asha-Lata Rao"),
        ("Dr. Meera  Devi", "Dr. Meera Devi"),
    ],
)
def test_nominee_name_valid(raw: str, expected: str):
    c = NomineeCreate(
        policy_id=1,
        full_name=raw,
        relationship_to_insured="Spouse",
        share_percentage=Decimal("50.00"),
    )
    assert c.full_name == expected
    assert NomineeUpdate(full_name=raw).full_name == expected


@pytest.mark.parametrize(
    "bad_name",
    ["", "   ", "A", "123456", "...---", "John123", "Jane@Doe", "X" * 201],
)
def test_nominee_name_invalid(bad_name: str):
    with pytest.raises(ValidationError):
        NomineeCreate(
            policy_id=1,
            full_name=bad_name,
            relationship_to_insured="Spouse",
            share_percentage=Decimal("50.00"),
        )
    with pytest.raises(ValidationError):
        NomineeUpdate(full_name=bad_name)


# ---------------------------------------------------------------------------
# Relationship validation
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Spouse", "Spouse"),
        ("  spouse ", "Spouse"),
        ("CHILD", "Child"),
        ("parent", "Parent"),
        ("Sibling", "Sibling"),
        ("other", "Other"),
    ],
)
def test_nominee_relationship_valid(raw: str, expected: str):
    c = NomineeCreate(
        policy_id=1,
        full_name="Test Nominee",
        relationship_to_insured=raw,
        share_percentage=Decimal("50.00"),
    )
    assert c.relationship_to_insured == expected
    assert NomineeUpdate(relationship_to_insured=raw).relationship_to_insured == expected


@pytest.mark.parametrize("bad_rel", ["Friend", "Cousin", "", "   ", "Unknown"])
def test_nominee_relationship_invalid(bad_rel: str):
    with pytest.raises(ValidationError):
        NomineeCreate(
            policy_id=1,
            full_name="Test Nominee",
            relationship_to_insured=bad_rel,
            share_percentage=Decimal("50.00"),
        )
    with pytest.raises(ValidationError):
        NomineeUpdate(relationship_to_insured=bad_rel)


# ---------------------------------------------------------------------------
# Share percentage boundaries
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad_share",
    [
        Decimal("0"),
        Decimal("-1"),
        Decimal("100.01"),
        Decimal("0.004"),
        Decimal("33.336"),
        Decimal("99.999"),
        Decimal("12.345"),
    ],
)
def test_nominee_share_invalid_bounds_and_precision(bad_share: Decimal):
    with pytest.raises(ValidationError):
        NomineeCreate(
            policy_id=1,
            full_name="Test Nominee",
            relationship_to_insured="Spouse",
            share_percentage=bad_share,
        )
    with pytest.raises(ValidationError):
        NomineeUpdate(share_percentage=bad_share)


@pytest.mark.parametrize(
    "valid_share,expected",
    [
        (Decimal("25"), Decimal("25")),
        (Decimal("25.5"), Decimal("25.5")),
        (Decimal("25.50"), Decimal("25.50")),
        (Decimal("33.33"), Decimal("33.33")),
        (Decimal("100.00"), Decimal("100.00")),
    ],
)
def test_nominee_share_valid_precision_and_exact_100(valid_share: Decimal, expected: Decimal):
    c = NomineeCreate(
        policy_id=1,
        full_name="Test Nominee",
        relationship_to_insured="Spouse",
        share_percentage=valid_share,
    )
    assert c.share_percentage == expected
    u = NomineeUpdate(share_percentage=valid_share)
    assert u.share_percentage == expected


# ---------------------------------------------------------------------------
# End-to-end POST & PATCH: shares, precision, primary, partial updates, RBAC
# ---------------------------------------------------------------------------
def test_nominee_api_primary_share_policy_and_claimant_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, db = _client_env(tmp_path, monkeypatch)
    try:
        with TestClient(app) as client:
            # Invalid policy ID -> 404
            r_miss_pol = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": 99999,
                    "full_name": "Valid Name",
                    "relationship_to_insured": "Spouse",
                    "share_percentage": 50,
                    "is_primary": True,
                },
            )
            assert r_miss_pol.status_code == 404

            # Inactive claimant -> 400
            r_inact = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "user_id": db.u_inactive.id,
                    "full_name": "Valid Name",
                    "relationship_to_insured": "Spouse",
                    "share_percentage": 50,
                },
            )
            assert r_inact.status_code == 400

            # Unauthorized role (ADMIN) as linked user -> 400
            r_adm_link = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "user_id": db.u_admin.id,
                    "full_name": "Valid Name",
                    "relationship_to_insured": "Spouse",
                    "share_percentage": 50,
                },
            )
            assert r_adm_link.status_code == 400

            # Nonexistent linked user -> 404
            r_bad_user = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "user_id": 99999,
                    "full_name": "Valid Name",
                    "relationship_to_insured": "Spouse",
                    "share_percentage": 50,
                },
            )
            assert r_bad_user.status_code == 404

            # Create first primary nominee (60%) linked to active CLAIMANT
            r1 = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "user_id": db.u_clm1.id,
                    "full_name": "  Meera  Rao  ",
                    "relationship_to_insured": " spouse ",
                    "share_percentage": 60,
                    "is_primary": True,
                    "phone": "+91 98765-43210",
                    "email": "  Meera.Rao@Example.com  ",
                },
            )
            assert r1.status_code == 201, r1.text
            n1 = r1.json()
            assert n1["full_name"] == "Meera Rao"
            assert n1["relationship_to_insured"] == "Spouse"
            assert n1["phone"] == "9876543210"
            assert n1["email"] == "Meera.Rao@Example.com"
            assert n1["is_primary"] is True

            # Second primary nominee on same policy -> 409 (first primary untouched!)
            r_dup_prim = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "full_name": "Arjun Rao",
                    "relationship_to_insured": "Child",
                    "share_percentage": 40,
                    "is_primary": True,
                },
            )
            assert r_dup_prim.status_code == 409
            assert "already has a primary nominee" in r_dup_prim.json()["detail"].lower()
            assert next(n for n in db.store[Nominee] if n.id == n1["id"]).is_primary is True

            # Combined share > 100% -> 400
            r_over_share = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "full_name": "Arjun Rao",
                    "relationship_to_insured": "Child",
                    "share_percentage": 40.01,
                    "is_primary": False,
                },
            )
            assert r_over_share.status_code == 400

            # Invalid >2 decimal precision rejected via POST with HTTP 422
            for bad_val in (0.004, 33.336, 99.999):
                r_bad_prec = client.post(
                    "/api/nominees",
                    headers=_hdr("tok-admin"),
                    json={
                        "policy_id": db.pol1.id,
                        "full_name": "Arjun Rao",
                        "relationship_to_insured": "Child",
                        "share_percentage": bad_val,
                        "is_primary": False,
                    },
                )
                assert r_bad_prec.status_code == 422, (bad_val, r_bad_prec.text)

            # Valid unregistered secondary nominee (40% -> total exactly 100%)
            r2 = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "user_id": None,
                    "full_name": "Arjun Rao",
                    "relationship_to_insured": "Child",
                    "share_percentage": 40,
                    "is_primary": False,
                },
            )
            assert r2.status_code == 201, r2.text
            n2 = r2.json()
            assert n2["user_id"] is None
            assert n2["is_primary"] is False

            # PUT endpoint removed -> 405 Method Not Allowed
            assert (
                client.put(
                    f"/api/nominees/{n2['id']}",
                    headers=_hdr("tok-admin"),
                    json={"email": "should.not.work@example.com"},
                ).status_code
                == 405
            )

            # Attempt to promote secondary nominee to primary via PATCH -> 409
            r_patch_prim = client.patch(
                f"/api/nominees/{n2['id']}",
                headers=_hdr("tok-admin"),
                json={"is_primary": True},
            )
            assert r_patch_prim.status_code == 409
            assert next(n for n in db.store[Nominee] if n.id == n1["id"]).is_primary is True
            assert next(n for n in db.store[Nominee] if n.id == n2["id"]).is_primary is False

            # Explicit null for all non-nullable fields rejected on PATCH -> 400
            for req_field in ("full_name", "relationship_to_insured", "share_percentage", "is_primary"):
                r_null = client.patch(
                    f"/api/nominees/{n2['id']}",
                    headers=_hdr("tok-admin"),
                    json={req_field: None},
                )
                assert r_null.status_code == 400, (req_field, r_null.text)

            # PATCH enforces phone, relationship, decimal precision, and share >100%
            assert (
                client.patch(
                    f"/api/nominees/{n2['id']}",
                    headers=_hdr("tok-admin"),
                    json={"phone": "12345678901"},
                ).status_code
                == 422
            )
            assert (
                client.patch(
                    f"/api/nominees/{n2['id']}",
                    headers=_hdr("tok-admin"),
                    json={"relationship_to_insured": "Friend"},
                ).status_code
                == 422
            )
            for bad_val in (0.004, 33.336, 99.999):
                assert (
                    client.patch(
                        f"/api/nominees/{n2['id']}",
                        headers=_hdr("tok-admin"),
                        json={"share_percentage": bad_val},
                    ).status_code
                    == 422
                )
            assert (
                client.patch(
                    f"/api/nominees/{n2['id']}",
                    headers=_hdr("tok-admin"),
                    json={"share_percentage": 40.01},
                ).status_code
                == 400
            )

            # Valid partial PATCH preserves all omitted fields
            r_partial = client.patch(
                f"/api/nominees/{n1['id']}",
                headers=_hdr("tok-admin"),
                json={"email": "Updated.Meera@Example.com"},
            )
            assert r_partial.status_code == 200, r_partial.text
            p1 = r_partial.json()
            assert p1["email"] == "Updated.Meera@Example.com"
            assert p1["full_name"] == "Meera Rao"
            assert p1["phone"] == "9876543210"
            assert p1["relationship_to_insured"] == "Spouse"
            assert Decimal(str(p1["share_percentage"])) == Decimal("60")
            assert p1["user_id"] == db.u_clm1.id
            assert p1["is_primary"] is True

            # Admin explicitly unmarks first primary (forged policy_id ignored), THEN promoting second succeeds
            assert (
                client.patch(
                    f"/api/nominees/{n1['id']}",
                    headers=_hdr("tok-admin"),
                    json={"is_primary": False, "policy_id": db.pol2.id},
                ).status_code
                == 200
            )
            assert next(n for n in db.store[Nominee] if n.id == n1["id"]).policy_id == db.pol1.id

            r_prom = client.patch(
                f"/api/nominees/{n2['id']}",
                headers=_hdr("tok-admin"),
                json={"is_primary": True},
            )
            assert r_prom.status_code == 200
            assert r_prom.json()["is_primary"] is True
            assert sum(1 for n in db.store[Nominee] if n.policy_id == db.pol1.id and n.is_primary) == 1

            # Valid formatted 17-char Indian mobile accepted on PATCH
            r_fmt_phone = client.patch(
                f"/api/nominees/{n2['id']}",
                headers=_hdr("tok-admin"),
                json={"phone": "+91 98765 - 43210"},
            )
            assert r_fmt_phone.status_code == 200
            assert r_fmt_phone.json()["phone"] == "9876543210"
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize(
    "sqlstate,expected_status",
    [
        ("23505", 409),
        ("23514", 400),
        ("23503", 400),
        ("23502", 400),
    ],
)
def test_nominee_integrity_error_rolls_back_and_hides_sql(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sqlstate: str,
    expected_status: int,
):
    from sqlalchemy.exc import IntegrityError

    class _FakePgError(Exception):
        def __init__(self, msg: str, code: str):
            super().__init__(msg)
            self.sqlstate = code

    app, db = _client_env(tmp_path, monkeypatch)
    try:
        with TestClient(app) as client:
            # First create a valid nominee so PATCH can be tested too
            created = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "full_name": "Initial Nominee",
                    "relationship_to_insured": "Spouse",
                    "share_percentage": 50,
                    "is_primary": False,
                },
            )
            assert created.status_code == 201
            nom_id = created.json()["id"]

            def _raise_integrity() -> None:
                raise IntegrityError(
                    "INSERT INTO nominees SECRET_SQL_STATEMENT",
                    {"secret": "internal"},
                    _FakePgError("DETAIL: secret database constraint info", sqlstate),
                )

            orig_commit = db.commit
            db.commit = _raise_integrity  # type: ignore[method-assign]

            # POST IntegrityError
            r_post = client.post(
                "/api/nominees",
                headers=_hdr("tok-admin"),
                json={
                    "policy_id": db.pol1.id,
                    "full_name": "Conflict Nominee",
                    "relationship_to_insured": "Child",
                    "share_percentage": 25,
                    "is_primary": False,
                },
            )
            assert r_post.status_code == expected_status
            assert "SECRET_SQL_STATEMENT" not in r_post.text
            assert "secret database constraint info" not in r_post.text
            assert db.rollback_calls == 1

            # PATCH IntegrityError
            r_patch = client.patch(
                f"/api/nominees/{nom_id}",
                headers=_hdr("tok-admin"),
                json={"email": "updated@example.com"},
            )
            assert r_patch.status_code == expected_status
            assert "SECRET_SQL_STATEMENT" not in r_patch.text
            assert db.rollback_calls == 2

            # Restore commit and verify session remains usable
            db.commit = orig_commit  # type: ignore[method-assign]
            r_list = client.get("/api/nominees", headers=_hdr("tok-admin"))
            assert r_list.status_code == 200
            assert len(r_list.json()) >= 1
    finally:
        app.dependency_overrides.clear()


def test_concurrent_primary_nominee_creation_allows_only_one(tmp_path: Path):
    """Simulate two concurrent transactions serialized by the policy row lock."""
    from fastapi import HTTPException
    from utils.helpers import validate_single_primary_nominee

    db = _NomineeDB(tmp_path)
    results: list[str] = []
    barrier = threading.Barrier(2)

    def _worker(name: str) -> None:
        barrier.wait()
        with db._lock:
            try:
                validate_single_primary_nominee(db, db.pol1.id, policy_locked=True)  # type: ignore[arg-type]
                db.add(
                    Nominee(
                        policy_id=db.pol1.id,
                        full_name=name,
                        relationship_to_insured="Spouse",
                        share_percentage=Decimal("50.00"),
                        is_primary=True,
                        created_at=_now(),
                        updated_at=_now(),
                    )
                )
                results.append("ok")
            except HTTPException as exc:
                assert exc.status_code == 409
                results.append("conflict")

    t1 = threading.Thread(target=_worker, args=("Nominee One",))
    t2 = threading.Thread(target=_worker, args=("Nominee Two",))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert sorted(results) == ["conflict", "ok"]
    assert sum(1 for n in db.store[Nominee] if n.policy_id == db.pol1.id and n.is_primary) == 1
