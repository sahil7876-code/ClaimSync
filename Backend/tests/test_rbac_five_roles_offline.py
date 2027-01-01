"""
Comprehensive Phase 2 Five-Role RBAC & Security Tests (Offline).

Covers:
- All 5 roles: SUPER_ADMIN, ADMIN, CLAIMS_OFFICER, VERIFIER, CLAIMANT
- Unauthenticated (401), inactive (403), unknown/invalid role default-deny (403)
- SUPER_ADMIN hierarchy: manages ADMIN; no HTTP endpoint grants SUPER_ADMIN
- ADMIN cannot create/modify/promote/demote/deactivate SUPER_ADMIN or peer ADMIN or self
- CLAIMS_OFFICER strictly scoped to assigned claims; recommends only; CANNOT decide
- VERIFIER strictly scoped to assigned verification tasks; CANNOT decide/change status/upload
- CLAIMANT strictly isolated and sanitized from internal staff remarks
- Invalid claim status transitions rejected (state machine)
- Dual officer + verifier assignment restricted to ADMIN/SUPER_ADMIN
- Master data writes restricted to ADMIN/SUPER_ADMIN
- Persistent system_settings enforces SYSTEM (SUPER_ADMIN only) vs OPERATIONAL
- Append-only AuditLog entries recorded with zero secret/password/token leakage
- Firebase verify_id_token enforces check_revoked=True
"""

from __future__ import annotations

import sys
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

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
    ClaimType,
    ClaimTypeDocumentRequirement,
    Document,
    DocumentAnalysis,
    DocumentType,
    ExtractedField,
    Nominee,
    OcrResult,
    Policy,
    Policyholder,
    Role,
    SystemSetting,
    User,
    VerificationResult,
)
from routes import admin as admin_routes  # noqa: E402
from services import firebase_auth  # noqa: E402


def _now() -> datetime:
    return datetime.now(timezone.utc)


class _Q:
    def __init__(self, session: "_DB", entities: tuple[Any, ...]):
        self.session = session
        self.entities = entities
        self._filters: list[Any] = []
        self._joined_doc = False

    def options(self, *_a: Any) -> "_Q":
        return self

    def with_for_update(self) -> "_Q":
        return self

    def join(self, target: Any, *_a: Any, **_kw: Any) -> "_Q":
        if target is Document:
            self._joined_doc = True
        return self

    def filter(self, *criteria: Any) -> "_Q":
        self._filters.extend(criteria)
        return self

    def order_by(self, *_a: Any) -> "_Q":
        return self

    def group_by(self, *_a: Any) -> "_Q":
        return self

    def limit(self, *_a: Any) -> "_Q":
        return self

    def _source_rows(self) -> list[Any]:
        target = self.entities[0]
        if "avg" in str(target).lower():
            return list(self.session.store.get(OcrResult, []))
        col_cls = getattr(target, "class_", target)
        return list(self.session.store.get(col_cls, []))

    def _eval(self, obj: Any, expr: Any) -> bool:
        cls_name = type(expr).__name__
        if cls_name == "BinaryExpression":
            left_key = getattr(expr.left, "key", None)
            left_tbl = getattr(getattr(expr.left, "table", None), "name", None)
            right = expr.right
            op_name = expr.operator.__name__

            if left_key is None and hasattr(expr.left, "clauses"):
                inner = list(expr.left.clauses)
                if inner and getattr(inner[0], "key", None):
                    actual = str(getattr(obj, inner[0].key) or "").lower()
                    val = str(getattr(right, "value", "") or "").lower()
                    return actual == val
                return True

            if self._joined_doc and left_tbl == "documents" and left_key == "claim_id":
                doc = next((d for d in self.session.store[Document] if d.id == obj.document_id), None)
                actual = doc.claim_id if doc else None
            elif left_key is not None and hasattr(obj, left_key):
                actual = getattr(obj, left_key)
            else:
                return True

            if type(right).__name__ == "Null":
                return actual is None if op_name == "is_" else actual is not None
            if type(right).__name__ == "True_":
                return (actual is True) if op_name in ("is_", "eq") else (actual is not True)
            if type(right).__name__ == "False_":
                return (actual is False) if op_name in ("is_", "eq") else (actual is not False)

            val = getattr(right, "value", None)
            if op_name in ("eq", "is_"):
                return actual == val
            if op_name in ("ne", "is_not"):
                return actual != val
            if op_name == "in_op":
                return actual in (val or [])
            if op_name == "ilike_op":
                return str(val or "").strip("%").lower() in str(actual or "").lower()
            return True

        if cls_name == "BooleanClauseList":
            if expr.operator.__name__ == "or_":
                return any(self._eval(obj, c) for c in expr.clauses)
            return all(self._eval(obj, c) for c in expr.clauses)
        return True

    def _filtered(self) -> list[Any]:
        return [r for r in self._source_rows() if all(self._eval(r, c) for c in self._filters)]

    def _project(self, obj: Any) -> Any:
        if len(self.entities) == 1:
            ent = self.entities[0]
            if hasattr(ent, "key") and not hasattr(ent, "__table__"):
                return (getattr(obj, ent.key),)
            return obj
        return tuple(getattr(obj, ent.key) for ent in self.entities)

    def all(self) -> list[Any]:
        if len(self.entities) == 2 and getattr(self.entities[0], "key", None) == "ocr_status":
            counts: dict[str, int] = {}
            for r in self._filtered():
                counts[r.ocr_status] = counts.get(r.ocr_status, 0) + 1
            return list(counts.items())
        return [self._project(r) for r in self._filtered()]

    def first(self) -> Any:
        rows = self.all()
        return rows[0] if rows else None

    def count(self) -> int:
        return len(self._filtered())

    def scalar(self) -> Any:
        ent = self.entities[0]
        if "avg" in str(ent).lower():
            vals = [float(r.ocr_confidence) for r in self._filtered() if r.ocr_confidence is not None]
            return (sum(vals) / len(vals)) if vals else None
        if "count" in str(ent).lower():
            return len(self._filtered())
        first = self.first()
        if first is None:
            return None
        return first[0] if isinstance(first, tuple) else first


class _DB:
    def __init__(self, tmp_path: Path):
        now = _now()
        self.roles = [
            Role(id=1, role_code="ADMIN", role_name="Admin"),
            Role(id=2, role_code="CLAIMS_OFFICER", role_name="Claims Officer"),
            Role(id=3, role_code="VERIFIER", role_name="Verifier"),
            Role(id=4, role_code="CLAIMANT", role_name="Claimant"),
            Role(id=5, role_code="SUPER_ADMIN", role_name="Super Admin"),
            Role(id=6, role_code="BOGUS_ROLE", role_name="Bogus"),
        ]
        r = {x.role_code: x for x in self.roles}

        self.u_super = User(id=1, firebase_uid="tok-super", email="super@t.io", first_name="S", last_name="A", full_name="Super Admin", role_id=5, role=r["SUPER_ADMIN"], is_active=True, created_at=now, updated_at=now)
        self.u_admin = User(id=2, firebase_uid="tok-admin", email="admin@t.io", first_name="A", last_name="D", full_name="Admin One", role_id=1, role=r["ADMIN"], is_active=True, created_at=now, updated_at=now)
        self.u_admin2 = User(id=3, firebase_uid="tok-admin2", email="admin2@t.io", first_name="A", last_name="2", full_name="Admin Two", role_id=1, role=r["ADMIN"], is_active=True, created_at=now, updated_at=now)
        self.u_off1 = User(id=4, firebase_uid="tok-off1", email="off1@t.io", first_name="O", last_name="1", full_name="Officer One", role_id=2, role=r["CLAIMS_OFFICER"], is_active=True, created_at=now, updated_at=now)
        self.u_off2 = User(id=5, firebase_uid="tok-off2", email="off2@t.io", first_name="O", last_name="2", full_name="Officer Two", role_id=2, role=r["CLAIMS_OFFICER"], is_active=True, created_at=now, updated_at=now)
        self.u_ver1 = User(id=6, firebase_uid="tok-ver1", email="ver1@t.io", first_name="V", last_name="1", full_name="Verifier One", role_id=3, role=r["VERIFIER"], is_active=True, created_at=now, updated_at=now)
        self.u_ver2 = User(id=7, firebase_uid="tok-ver2", email="ver2@t.io", first_name="V", last_name="2", full_name="Verifier Two", role_id=3, role=r["VERIFIER"], is_active=True, created_at=now, updated_at=now)
        self.u_clm1 = User(id=8, firebase_uid="tok-clm1", email="clm1@t.io", first_name="C", last_name="1", full_name="Claimant One", role_id=4, role=r["CLAIMANT"], is_active=True, created_at=now, updated_at=now)
        self.u_clm2 = User(id=9, firebase_uid="tok-clm2", email="clm2@t.io", first_name="C", last_name="2", full_name="Claimant Two", role_id=4, role=r["CLAIMANT"], is_active=True, created_at=now, updated_at=now)
        self.u_inactive = User(id=10, firebase_uid="tok-inactive", email="off@t.io", first_name="I", last_name="N", full_name="Inactive User", role_id=4, role=r["CLAIMANT"], is_active=False, created_at=now, updated_at=now)
        self.u_bogus = User(id=11, firebase_uid="tok-bogus", email="bogus@t.io", first_name="B", last_name="G", full_name="Bogus Role User", role_id=6, role=r["BOGUS_ROLE"], is_active=True, created_at=now, updated_at=now)

        self.ph1 = Policyholder(id=101, holder_code="PH-1", user_id=8, full_name="Claimant One", kyc_status="VERIFIED", created_at=now, updated_at=now)
        self.ph2 = Policyholder(id=102, holder_code="PH-2", user_id=9, full_name="Claimant Two", kyc_status="VERIFIED", created_at=now, updated_at=now)
        self.pol1 = Policy(id=201, policy_number="POL-1", policyholder_id=101, policyholder=self.ph1, plan_name="Plan 1", policy_type="Term", sum_assured=Decimal("500000.00"), start_date=date(2020, 1, 1), status="ACTIVE", created_at=now, updated_at=now)
        self.pol2 = Policy(id=202, policy_number="POL-2", policyholder_id=102, policyholder=self.ph2, plan_name="Plan 2", policy_type="Term", sum_assured=Decimal("500000.00"), start_date=date(2020, 1, 1), status="ACTIVE", created_at=now, updated_at=now)

        self.ct = ClaimType(id=1, code="DEATH", name="Death Claim", is_active=True)
        self.dt = DocumentType(id=1, code="DEATH_CERTIFICATE", name="Death Certificate", expected_fields=["deceased_name"], is_active=True)
        self.req = ClaimTypeDocumentRequirement(id=1, claim_type_id=1, document_type_id=1, is_mandatory=True, display_order=1)

        # Claim 1 assigned to Officer 1 & Verifier 1 (UNDER_REVIEW)
        self.c1 = Claim(
            id=501, claim_number="CLM-1", policy_id=201, policy=self.pol1, policyholder_id=101, policyholder=self.ph1,
            claimant_user_id=8, claim_type_id=1, claim_type=self.ct,
            assigned_officer_id=4, assigned_officer=self.u_off1,
            assigned_verifier_id=6, assigned_verifier=self.u_ver1,
            incident_date=date(2026, 1, 10), claim_amount=Decimal("200000.00"),
            intake_notes="Internal intake secret", admin_remarks="Internal admin remark",
            status="UNDER_REVIEW", priority="NORMAL", completeness_score=Decimal("100.00"),
            missing_document_count=0, has_suspicious_flags=False, submitted_at=now, created_at=now, updated_at=now,
        )
        # Claim 2 assigned to Officer 2 & Verifier 2 (SUBMITTED)
        self.c2 = Claim(
            id=502, claim_number="CLM-2", policy_id=202, policy=self.pol2, policyholder_id=102, policyholder=self.ph2,
            claimant_user_id=9, claim_type_id=1, claim_type=self.ct,
            assigned_officer_id=5, assigned_officer=self.u_off2,
            assigned_verifier_id=7, assigned_verifier=self.u_ver2,
            incident_date=date(2026, 1, 12), claim_amount=Decimal("150000.00"),
            status="SUBMITTED", priority="HIGH", completeness_score=Decimal("50.00"),
            missing_document_count=1, has_suspicious_flags=False, submitted_at=now, created_at=now, updated_at=now,
        )
        # Claim 3 unassigned DRAFT by Claimant 1
        self.c3 = Claim(
            id=503, claim_number="CLM-3", policy_id=201, policy=self.pol1, policyholder_id=101, policyholder=self.ph1,
            claimant_user_id=8, claim_type_id=1, claim_type=self.ct,
            assigned_officer_id=None, assigned_verifier_id=None,
            incident_date=date(2026, 1, 15), claim_amount=Decimal("100000.00"),
            status="DRAFT", priority="NORMAL", completeness_score=Decimal("0.00"),
            missing_document_count=1, has_suspicious_flags=False, submitted_at=None, created_at=now, updated_at=now,
        )

        f1 = tmp_path / "c1.png"
        f2 = tmp_path / "c2.png"
        f1.write_bytes(b"\x89PNG\r\n\x1a\nONE")
        f2.write_bytes(b"\x89PNG\r\n\x1a\nTWO")

        self.d1 = Document(id=901, claim_id=501, claim=self.c1, uploaded_by_user_id=8, declared_document_type_id=1, classified_document_type_id=1, declared_document_type=self.dt, classified_document_type=self.dt, original_filename="c1.png", stored_filename="c1.png", file_path="c1.png", file_extension="png", mime_type="image/png", file_size_bytes=12, sha256_hash="h1", is_duplicate=False, is_suspicious=False, ocr_status="COMPLETED", uploaded_at=now, updated_at=now)
        self.d2 = Document(id=902, claim_id=502, claim=self.c2, uploaded_by_user_id=9, declared_document_type_id=1, classified_document_type_id=1, declared_document_type=self.dt, classified_document_type=self.dt, original_filename="c2.png", stored_filename="c2.png", file_path="c2.png", file_extension="png", mime_type="image/png", file_size_bytes=12, sha256_hash="h2", is_duplicate=False, is_suspicious=False, ocr_status="COMPLETED", uploaded_at=now, updated_at=now)

        self.vr1 = VerificationResult(id=701, claim_id=501, document_id=901, check_category="field_comparison", check_name="Name Match", expected_value="Claimant One", extracted_value="Claimant One", verification_status="MATCH", severity="INFO", is_human_reviewed=False, checked_at=now)
        self.vr2 = VerificationResult(id=702, claim_id=502, document_id=902, check_category="field_comparison", check_name="Name Match", expected_value="Claimant Two", extracted_value="Claimant Two", verification_status="MATCH", severity="INFO", is_human_reviewed=False, checked_at=now)

        self.store: dict[type[Any], list[Any]] = {
            Role: self.roles,
            User: [self.u_super, self.u_admin, self.u_admin2, self.u_off1, self.u_off2, self.u_ver1, self.u_ver2, self.u_clm1, self.u_clm2, self.u_inactive, self.u_bogus],
            Policyholder: [self.ph1, self.ph2],
            Policy: [self.pol1, self.pol2],
            Nominee: [],
            ClaimType: [self.ct],
            DocumentType: [self.dt],
            ClaimTypeDocumentRequirement: [self.req],
            Claim: [self.c1, self.c2, self.c3],
            Document: [self.d1, self.d2],
            OcrResult: [],
            ExtractedField: [],
            DocumentAnalysis: [],
            VerificationResult: [self.vr1, self.vr2],
            ClaimStatusHistory: [],
            AuditLog: [],
            SystemSetting: [],
        }
        self._next_id = 1000

    def query(self, *entities: Any) -> _Q:
        return _Q(self, entities)

    def add(self, obj: Any) -> None:
        if getattr(obj, "id", None) is None and hasattr(obj, "id") and type(obj) is not SystemSetting:
            obj.id = self._next_id
            self._next_id += 1
        self.store.setdefault(type(obj), []).append(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None

    def refresh(self, _obj: Any) -> None:
        return None


def _hdr(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


def test_five_role_rbac_hierarchy_workflow_and_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db = _DB(tmp_path)
    monkeypatch.setattr(firebase_auth, "verify_firebase_token", lambda t: {"uid": t, "email": f"{t}@t.io"})
    monkeypatch.setattr(admin_routes, "set_firebase_user_disabled", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        admin_routes,
        "create_firebase_user",
        lambda **kw: SimpleNamespace(uid=f"fb-{kw['email']}"),
    )

    app = main_module.create_app()
    app.dependency_overrides[get_db] = lambda: db
    try:
        with (
            patch("routes.documents.get_upload_dir", return_value=tmp_path.resolve()),
            patch("routes.documents.resolve_stored_file_path", side_effect=lambda p: (tmp_path / p).resolve()),
            TestClient(app) as c,
        ):
            # 1. Unauthenticated, inactive, and unknown/bogus role rejected (default-deny)
            assert c.get("/api/claims").status_code == 401
            assert c.get("/api/claims", headers=_hdr("tok-inactive")).status_code == 403
            assert c.get("/api/claims", headers=_hdr("tok-bogus")).status_code == 403
            assert c.get("/api/auth/me", headers=_hdr("tok-bogus")).status_code == 403

            # 2. SUPER_ADMIN hierarchy enforcement
            # ADMIN cannot create SUPER_ADMIN or ADMIN
            assert c.post("/api/admin/users", headers=_hdr("tok-admin"), json={"email": "newsa@t.io", "role_code": "SUPER_ADMIN"}).status_code == 403
            assert c.post("/api/admin/users", headers=_hdr("tok-admin"), json={"email": "newadm@t.io", "role_code": "ADMIN"}).status_code == 403
            # ADMIN cannot promote to SUPER_ADMIN or ADMIN, nor modify peer ADMIN or SUPER_ADMIN
            assert c.patch("/api/admin/users/4/role", headers=_hdr("tok-admin"), json={"role_code": "SUPER_ADMIN"}).status_code == 403
            assert c.patch("/api/admin/users/4/role", headers=_hdr("tok-admin"), json={"role_code": "ADMIN"}).status_code == 403
            assert c.patch("/api/admin/users/1/role", headers=_hdr("tok-admin"), json={"role_code": "CLAIMANT"}).status_code == 403
            assert c.patch("/api/admin/users/1/status", headers=_hdr("tok-admin"), json={"is_active": False}).status_code == 403
            assert c.patch("/api/admin/users/3/role", headers=_hdr("tok-admin"), json={"role_code": "VERIFIER"}).status_code == 403
            assert c.patch("/api/admin/users/3/status", headers=_hdr("tok-admin"), json={"is_active": False}).status_code == 403
            # ADMIN cannot modify own role (self-escalation/self-change blocked)
            assert c.patch("/api/admin/users/2/role", headers=_hdr("tok-admin"), json={"role_code": "SUPER_ADMIN"}).status_code == 403
            # SUPER_ADMIN cannot create/promote SUPER_ADMIN over HTTP API either (CLI-only!)
            assert c.post("/api/admin/users", headers=_hdr("tok-super"), json={"email": "sa2@t.io", "role_code": "SUPER_ADMIN"}).status_code == 403
            assert c.patch("/api/admin/users/2/role", headers=_hdr("tok-super"), json={"role_code": "SUPER_ADMIN"}).status_code == 403
            # SUPER_ADMIN CAN create, activate/deactivate ADMIN accounts
            r_new_admin = c.post("/api/admin/users", headers=_hdr("tok-super"), json={"email": "created.admin@t.io", "first_name": "New", "last_name": "Admin", "role_code": "ADMIN"})
            assert r_new_admin.status_code == 201, r_new_admin.text
            assert c.patch("/api/admin/users/3/status", headers=_hdr("tok-super"), json={"is_active": False}).status_code == 200
            assert c.patch("/api/admin/users/3/status", headers=_hdr("tok-super"), json={"is_active": True}).status_code == 200

            # 3. CLAIMS_OFFICER assignment scoping & recommendation-only workflow
            assert [cl["claim_number"] for cl in c.get("/api/claims", headers=_hdr("tok-off1")).json()] == ["CLM-1"]
            assert c.get("/api/claims/CLM-2", headers=_hdr("tok-off1")).status_code == 403
            assert c.get("/api/documents/902/download", headers=_hdr("tok-off1")).status_code == 403
            assert c.post("/api/claims/CLM-2/recommend", headers=_hdr("tok-off1"), json={"recommended_action": "APPROVE"}).status_code == 403
            # Officer cannot decide APPROVED, REJECTED, or SETTLED even on assigned claim
            for final_st in ("APPROVED", "REJECTED", "SETTLED"):
                assert c.patch("/api/claims/CLM-1/status", headers=_hdr("tok-off1"), json={"status": final_st}).status_code == 403
            # Officer cannot assign claims or edit master data or view audit logs
            assert c.patch("/api/admin/claims/CLM-2/assign", headers=_hdr("tok-off1"), json={"assigned_officer_id": 4}).status_code == 403
            assert c.post("/api/customers", headers=_hdr("tok-off1"), json={"full_name": "Nope"}).status_code == 403
            assert c.get("/api/audit-logs", headers=_hdr("tok-off1")).status_code == 403
            assert c.post("/api/followups", headers=_hdr("tok-off1"), json={"claim_id": "CLM-2", "title": "Cross"}).status_code == 403
            # Officer CAN submit recommendation on assigned claim CLM-1
            rec = c.post("/api/claims/CLM-1/recommend", headers=_hdr("tok-off1"), json={"recommended_action": "APPROVE", "remarks": "Docs look complete"})
            assert rec.status_code == 200
            assert rec.json()["recommended_action"] == "APPROVE"
            assert rec.json()["status"] == "UNDER_REVIEW"  # Status untouched!

            # 4. VERIFIER assignment scoping & restrictions
            assert [cl["claim_number"] for cl in c.get("/api/claims", headers=_hdr("tok-ver1")).json()] == ["CLM-1"]
            assert c.get("/api/claims/CLM-2", headers=_hdr("tok-ver1")).status_code == 403
            assert c.get("/api/documents/902/download", headers=_hdr("tok-ver1")).status_code == 403
            assert c.patch("/api/verification/results/702/review", headers=_hdr("tok-ver1"), json={"reviewer_notes": "wrong"}).status_code == 403
            # Verifier cannot change claim status, recommend, upload, create claim, or create followups
            assert c.patch("/api/claims/CLM-1/status", headers=_hdr("tok-ver1"), json={"status": "PENDING_DOCUMENTS"}).status_code == 403
            assert c.patch("/api/claims/CLM-1/status", headers=_hdr("tok-ver1"), json={"status": "APPROVED"}).status_code == 403
            assert c.post("/api/claims/CLM-1/recommend", headers=_hdr("tok-ver1"), json={"recommended_action": "APPROVE"}).status_code == 403
            assert c.post("/api/claims", headers=_hdr("tok-ver1"), json={"policy_number": "POL-1", "claim_amount": 100}).status_code == 403
            assert c.post("/api/documents/upload", headers=_hdr("tok-ver1"), data={"claim_id": "CLM-1"}, files={"file": ("x.png", b"\x89PNG\r\n\x1a\n123", "image/png")}).status_code == 403
            assert c.post("/api/followups", headers=_hdr("tok-ver1"), json={"claim_id": "CLM-1", "title": "Ping"}).status_code == 403
            # Verifier CAN review assigned verification check & download assigned doc
            assert c.get("/api/documents/901/download", headers=_hdr("tok-ver1")).status_code == 200
            vr_ok = c.patch("/api/verification/results/701/review", headers=_hdr("tok-ver1"), json={"reviewer_notes": "Verified against ID"})
            assert vr_ok.status_code == 200
            assert vr_ok.json()["is_human_reviewed"] is True
            assert vr_ok.json()["reviewed_by_user_id"] == 6
            assert vr_ok.json()["reviewer_notes"] == "Verified against ID"

            # 5. CLAIMANT isolation & internal remark sanitization
            clm_detail = c.get("/api/claims/CLM-1", headers=_hdr("tok-clm1"))
            assert clm_detail.status_code == 200
            assert clm_detail.json()["admin_remarks"] is None
            assert clm_detail.json()["intake_notes"] is None
            assert clm_detail.json()["recommendation_remarks"] is None
            assert clm_detail.json()["verification_results"] == []
            assert c.get("/api/claims/CLM-2", headers=_hdr("tok-clm1")).status_code == 403
            assert c.get("/api/documents/902/download", headers=_hdr("tok-clm1")).status_code == 403

            # 6. Dual assignment + Final decisions + State machine
            assign_ok = c.patch("/api/admin/claims/CLM-2/assign", headers=_hdr("tok-admin"), json={"assigned_officer_id": 4, "assigned_verifier_id": 6})
            assert assign_ok.status_code == 200
            # Wrong role rejected on assignment
            assert c.patch("/api/admin/claims/CLM-2/assign", headers=_hdr("tok-admin"), json={"assigned_officer_id": 6}).status_code == 400
            assert c.patch("/api/admin/claims/CLM-2/assign", headers=_hdr("tok-admin"), json={"assigned_verifier_id": 4}).status_code == 400
            # Invalid state transition (DRAFT -> APPROVED) rejected
            assert c.patch("/api/claims/CLM-3/status", headers=_hdr("tok-admin"), json={"status": "APPROVED"}).status_code == 400
            # ADMIN approves CLM-1, then SUPER_ADMIN settles CLM-1, then terminal reversal blocked
            assert c.patch("/api/claims/CLM-1/status", headers=_hdr("tok-admin"), json={"status": "APPROVED", "decision_reason": "All verified"}).status_code == 200
            assert c.patch("/api/claims/CLM-1/status", headers=_hdr("tok-super"), json={"status": "SETTLED", "decision_reason": "Payout released"}).status_code == 200
            assert c.patch("/api/claims/CLM-1/status", headers=_hdr("tok-super"), json={"status": "REJECTED"}).status_code == 400
            assert c.patch("/api/claims/CLM-1/status", headers=_hdr("tok-admin"), json={"status": "UNDER_REVIEW"}).status_code == 400

            # 7. Persistent system_settings scope enforcement
            assert c.put("/api/settings", headers=_hdr("tok-admin"), json={"ocr_confidence_threshold": 82}).status_code == 200
            assert c.put("/api/settings", headers=_hdr("tok-admin"), json={"settings": [{"key": "allow_public_registration", "value": False, "scope": "SYSTEM"}]}).status_code == 403
            sa_set = c.put("/api/settings", headers=_hdr("tok-super"), json={"settings": [{"key": "allow_public_registration", "value": False, "scope": "SYSTEM"}]})
            assert sa_set.status_code == 200
            assert sa_set.json()["can_edit_system_settings"] is True
            assert c.get("/api/settings", headers=_hdr("tok-admin")).json()["can_edit_system_settings"] is False

            # 8. Audit logs populated with security-critical events & zero secrets
            audit_types = {a.event_type for a in db.store[AuditLog]}
            for expected_ev in (
                "USER_CREATED",
                "USER_STATUS_UPDATED",
                "CLAIM_RECOMMENDATION_SUBMITTED",
                "VERIFICATION_RESULT_REVIEWED",
                "DOCUMENT_DOWNLOADED",
                "CLAIM_ASSIGNED",
                "CLAIM_DECISION_MADE",
                "SYSTEM_SETTINGS_UPDATED",
            ):
                assert expected_ev in audit_types, f"Missing audit event {expected_ev}"
            for a in db.store[AuditLog]:
                meta = a.event_metadata or {}
                for forbidden in ("password", "initial_password", "token", "id_token", "secret"):
                    assert forbidden not in meta

            # Admin/Super Admin can read merged audit logs; non-admins get 403
            assert c.get("/api/admin/audit-logs", headers=_hdr("tok-super")).status_code == 200
            assert c.get("/api/admin/audit-logs", headers=_hdr("tok-admin")).status_code == 200
            assert c.get("/api/admin/audit-logs", headers=_hdr("tok-ver1")).status_code == 403
            assert c.get("/api/admin/audit-logs", headers=_hdr("tok-clm1")).status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_verify_firebase_token_enforces_check_revoked(monkeypatch: pytest.MonkeyPatch):
    captured: dict[str, Any] = {}
    monkeypatch.setattr(firebase_auth, "initialize_firebase", lambda: None)

    def _fake_verify(token: str, check_revoked: bool = False):
        captured["token"] = token
        captured["check_revoked"] = check_revoked
        return {"uid": "u-1"}

    monkeypatch.setattr(firebase_auth.fb_auth, "verify_id_token", _fake_verify)
    decoded = firebase_auth.verify_firebase_token("tok-123")
    assert decoded["uid"] == "u-1"
    assert captured["check_revoked"] is True
