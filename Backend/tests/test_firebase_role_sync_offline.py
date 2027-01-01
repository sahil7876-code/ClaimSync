"""
Offline tests for opt-in Firebase Custom Claim -> PostgreSQL SUPER_ADMIN sync.

Covers:
1. Disabled feature flag (default false) does not promote.
2. Valid exact claim `claimsync_role: "SUPER_ADMIN"` promotes active user and logs audit entry.
3. Missing or invalid/wrong claim values do not promote.
4. Wrong email (token email != DB email, or outside allowlist) does not promote.
5. Inactive account is rejected (403) and not promoted.
6. Duplicate synchronization is idempotent (no duplicate AuditLog entry).
7. Existing SUPER_ADMIN is never automatically demoted when claim is absent.
8. Client-supplied role fields/headers are ignored.
9. Missing SUPER_ADMIN role row fails safely without crashing or elevating.
10. DB commit failure rolls back cleanly without partial in-memory elevation.
11. Unsynced Firebase user (not in PostgreSQL) receives 404 and is not auto-created as SUPER_ADMIN.
"""

from __future__ import annotations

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
from models import AuditLog, Role, User, utc_now  # noqa: E402
from services import firebase_auth  # noqa: E402


class _FakeQuery:
    def __init__(self, session: "_FakeSession", model: Any):
        self.session = session
        self.model = model
        self._filters: list[Any] = []

    def options(self, *_args: Any) -> "_FakeQuery":
        return self

    def filter(self, *exprs: Any) -> "_FakeQuery":
        self._filters.extend(exprs)
        return self

    def with_for_update(self) -> "_FakeQuery":
        return self

    def _matches(self, obj: Any) -> bool:
        for expr in self._filters:
            key = getattr(getattr(expr, "left", None), "key", None)
            val = getattr(getattr(expr, "right", None), "value", None)
            if key and getattr(obj, key, None) != val:
                return False
        return True

    def first(self) -> Any:
        rows = self.session.store.get(self.model, [])
        for row in rows:
            if self._matches(row):
                return row
        return None


class _FakeSession:
    def __init__(self, *, fail_commit: bool = False):
        now = utc_now()
        self.role_claimant = Role(id=4, role_code="CLAIMANT", role_name="Claimant", created_at=now)
        self.role_admin = Role(id=1, role_code="ADMIN", role_name="Admin", created_at=now)
        self.role_super = Role(id=5, role_code="SUPER_ADMIN", role_name="Super Admin", created_at=now)
        self.store: dict[Any, list[Any]] = {
            Role: [self.role_admin, self.role_claimant, self.role_super],
            User: [],
            AuditLog: [],
        }
        self.commits = 0
        self.rollbacks = 0
        self.fail_commit = fail_commit

    def query(self, model: Any) -> _FakeQuery:
        return _FakeQuery(self, model)

    def add(self, obj: Any) -> None:
        self.store.setdefault(type(obj), []).append(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        if self.fail_commit:
            raise RuntimeError("simulated db commit failure")
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def refresh(self, _obj: Any) -> None:
        return None


def _make_user(
    *,
    user_id: int = 10,
    uid: str = "uid-target",
    email: str = "candidate@example.invalid",
    role: Role,
    is_active: bool = True,
) -> User:
    now = utc_now()
    return User(
        id=user_id,
        firebase_uid=uid,
        email=email,
        first_name="Sample",
        last_name="User",
        full_name="Sample User",
        role_id=role.id,
        role=role,
        is_active=is_active,
        created_at=now,
        updated_at=now,
    )


def _client_with(db: _FakeSession, claims_map: dict[str, dict[str, Any]], monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        firebase_auth,
        "verify_firebase_token",
        lambda token: claims_map[token],
    )
    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    return app, TestClient(app)


def test_disabled_feature_flag_does_not_promote(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("ENABLE_FIREBASE_ROLE_SYNC", raising=False)
    monkeypatch.delenv("FIREBASE_ROLE_SYNC_ALLOWED_EMAILS", raising=False)
    db = _FakeSession()
    user = _make_user(role=db.role_claimant)
    db.add(user)

    app, client = _client_with(
        db,
        {"tok-valid": {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "claimsync_role": "SUPER_ADMIN"}},
        monkeypatch,
    )
    try:
        res = client.get("/api/auth/me", headers={"Authorization": "Bearer tok-valid"})
        assert res.status_code == 200
        assert res.json()["role_code"] == "CLAIMANT"
        assert user.role_id == db.role_claimant.id
        assert db.store[AuditLog] == []
    finally:
        app.dependency_overrides.clear()

    # Explicitly "false" also stays disabled
    monkeypatch.setenv("ENABLE_FIREBASE_ROLE_SYNC", "false")
    assert firebase_auth.sync_super_admin_from_firebase_claim(
        db, user, {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "claimsync_role": "SUPER_ADMIN"}  # type: ignore[arg-type]
    ) is False


def test_valid_claim_promotes_once_and_records_audit_log(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENABLE_FIREBASE_ROLE_SYNC", "true")
    monkeypatch.setenv("FIREBASE_ROLE_SYNC_ALLOWED_EMAILS", "candidate@example.invalid")
    db = _FakeSession()
    user = _make_user(role=db.role_claimant)
    db.add(user)

    app, client = _client_with(
        db,
        {"tok-sa": {"email_verified": True, "uid": "uid-target", "email": "Candidate@Example.Invalid", "claimsync_role": "SUPER_ADMIN"}},
        monkeypatch,
    )
    try:
        # First call promotes and writes audit entry
        r1 = client.get("/api/auth/me", headers={"Authorization": "Bearer tok-sa"})
        assert r1.status_code == 200
        assert r1.json()["role_code"] == "SUPER_ADMIN"
        assert user.role_id == db.role_super.id
        assert len(db.store[AuditLog]) == 1
        audit = db.store[AuditLog][0]
        assert audit.event_type == "SUPER_ADMIN_SYNCED_FROM_FIREBASE_CLAIM"
        assert audit.actor_role == "FIREBASE_CUSTOM_CLAIM"
        assert audit.target_id == str(user.id)
        assert audit.event_metadata["previous_role_code"] == "CLAIMANT"
        assert audit.event_metadata["new_role_code"] == "SUPER_ADMIN"

        # Duplicate call is strictly idempotent — no extra audit entry or commit
        r2 = client.get("/api/auth/me", headers={"Authorization": "Bearer tok-sa"})
        assert r2.status_code == 200
        assert r2.json()["role_code"] == "SUPER_ADMIN"
        assert len(db.store[AuditLog]) == 1
        assert db.commits == 1
    finally:
        app.dependency_overrides.clear()


def test_missing_wrong_claims_and_client_headers_never_promote(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENABLE_FIREBASE_ROLE_SYNC", "true")
    monkeypatch.delenv("FIREBASE_ROLE_SYNC_ALLOWED_EMAILS", raising=False)
    db = _FakeSession()
    user = _make_user(role=db.role_claimant)
    db.add(user)

    claims_map = {
        "tok-missing": {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid"},
        "tok-admin": {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "claimsync_role": "ADMIN"},
        "tok-lower": {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "claimsync_role": "super_admin"},
        "tok-list": {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "claimsync_role": ["SUPER_ADMIN"]},
        "tok-other-key": {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "role": "SUPER_ADMIN"},
    }
    app, client = _client_with(db, claims_map, monkeypatch)
    try:
        for tok in claims_map:
            res = client.get(
                "/api/auth/me",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "X-User-Role": "SUPER_ADMIN",
                    "X-Claimsync-Role": "SUPER_ADMIN",
                },
            )
            assert res.status_code == 200
            assert res.json()["role_code"] == "CLAIMANT"
        assert db.store[AuditLog] == []

        # Client-supplied role field in POST /api/auth/register is ignored
        reg = client.post(
            "/api/auth/register",
            headers={"Authorization": "Bearer tok-missing"},
            json={"email": "candidate@example.invalid", "role": "SUPER_ADMIN", "role_code": "SUPER_ADMIN"},
        )
        assert reg.status_code == 200
        assert reg.json()["role_code"] == "CLAIMANT"
    finally:
        app.dependency_overrides.clear()


def test_wrong_email_and_allowlist_block_promotion(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENABLE_FIREBASE_ROLE_SYNC", "true")
    monkeypatch.setenv("FIREBASE_ROLE_SYNC_ALLOWED_EMAILS", "approved@example.invalid")
    db = _FakeSession()
    user = _make_user(email="candidate@example.invalid", role=db.role_claimant)
    db.add(user)

    claims_map = {
        "tok-mismatch": {"email_verified": True, "uid": "uid-target", "email": "different@example.invalid", "claimsync_role": "SUPER_ADMIN"},
        "tok-no-email": {"email_verified": True, "uid": "uid-target", "claimsync_role": "SUPER_ADMIN"},
        "tok-not-allowed": {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "claimsync_role": "SUPER_ADMIN"},
    }
    app, client = _client_with(db, claims_map, monkeypatch)
    try:
        for tok in claims_map:
            res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok}"})
            assert res.status_code == 200
            assert res.json()["role_code"] == "CLAIMANT"
        assert db.store[AuditLog] == []
    finally:
        app.dependency_overrides.clear()


def test_inactive_user_and_unsynced_user_not_promoted(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENABLE_FIREBASE_ROLE_SYNC", "true")
    db = _FakeSession()
    inactive = _make_user(user_id=20, uid="uid-inactive", email="inactive@example.invalid", role=db.role_claimant, is_active=False)
    db.add(inactive)

    claims_map = {
        "tok-inactive": {"email_verified": True, "uid": "uid-inactive", "email": "inactive@example.invalid", "claimsync_role": "SUPER_ADMIN"},
        "tok-missing-db": {"email_verified": True, "uid": "uid-not-in-db", "email": "ghost@example.invalid", "claimsync_role": "SUPER_ADMIN"},
    }
    app, client = _client_with(db, claims_map, monkeypatch)
    try:
        assert client.get("/api/auth/me", headers={"Authorization": "Bearer tok-inactive"}).status_code == 403
        assert inactive.role_id == db.role_claimant.id
        assert client.get("/api/auth/me", headers={"Authorization": "Bearer tok-missing-db"}).status_code == 404
        assert db.store[AuditLog] == []
    finally:
        app.dependency_overrides.clear()


def test_existing_super_admin_is_never_demoted(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENABLE_FIREBASE_ROLE_SYNC", "true")
    db = _FakeSession()
    existing_sa = _make_user(user_id=1, uid="uid-sa", email="owner@example.invalid", role=db.role_super)
    db.add(existing_sa)

    app, client = _client_with(
        db,
        {"tok-no-claim": {"email_verified": True, "uid": "uid-sa", "email": "owner@example.invalid"}},
        monkeypatch,
    )
    try:
        res = client.get("/api/auth/me", headers={"Authorization": "Bearer tok-no-claim"})
        assert res.status_code == 200
        assert res.json()["role_code"] == "SUPER_ADMIN"
        assert existing_sa.role_id == db.role_super.id
        assert db.store[AuditLog] == []
    finally:
        app.dependency_overrides.clear()


def test_missing_role_row_and_commit_failure_roll_back_safely(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENABLE_FIREBASE_ROLE_SYNC", "true")
    monkeypatch.delenv("FIREBASE_ROLE_SYNC_ALLOWED_EMAILS", raising=False)

    # Missing SUPER_ADMIN role row
    db_no_role = _FakeSession()
    db_no_role.store[Role] = [db_no_role.role_claimant]
    user1 = _make_user(role=db_no_role.role_claimant)
    db_no_role.add(user1)
    assert firebase_auth.sync_super_admin_from_firebase_claim(
        db_no_role,  # type: ignore[arg-type]
        user1,
        {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "claimsync_role": "SUPER_ADMIN"},
    ) is False
    assert user1.role_id == db_no_role.role_claimant.id

    # Commit failure rolls back both DB and in-memory state
    db_fail = _FakeSession(fail_commit=True)
    user2 = _make_user(role=db_fail.role_claimant)
    db_fail.add(user2)
    assert firebase_auth.sync_super_admin_from_firebase_claim(
        db_fail,  # type: ignore[arg-type]
        user2,
        {"email_verified": True, "uid": "uid-target", "email": "candidate@example.invalid", "claimsync_role": "SUPER_ADMIN"},
    ) is False
    assert user2.role_id == db_fail.role_claimant.id
    assert user2.role.role_code == "CLAIMANT"
    assert db_fail.rollbacks == 1
