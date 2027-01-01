# ClaimSync Backend

AI-Powered Life Insurance Claims Management & Document Verification System — FastAPI Backend.

ClaimSync streamlines life insurance claim processing with centralized policyholder, policy, nominee, claim, and document management under a **five-role RBAC hierarchy** (`SUPER_ADMIN`, `ADMIN`, `CLAIMS_OFFICER`, `VERIFIER`, `CLAIMANT`), backed by explainable AI-assisted document processing (OpenCV, Tesseract OCR, Poppler PDF rendering, Scikit-learn TF-IDF + LogisticRegression classification, regex field extraction, and RapidFuzz matching).

> **Decision-support only:** AI checks never automatically approve, reject, or settle a claim, and OCR output alone is never proof of document authenticity. Final claim decisions (`APPROVED`, `REJECTED`, `SETTLED`) remain strictly under authorized human control (**`SUPER_ADMIN`** and **`ADMIN`** only), enforced by backend RBAC, an explicit status state machine, and PostgreSQL `CHECK` constraints.

---

## Architecture Overview

- **Backend**: FastAPI, Uvicorn, Pydantic, SQLAlchemy 2.x, PostgreSQL `19` (`psycopg` v3), Firebase Admin SDK
- **Security & Governance**: Five-role RBAC with default-deny authorization, Firebase ID token verification with `check_revoked=True`, append-only `audit_logs`, and persistent `system_settings` (`SYSTEM` vs `OPERATIONAL` scope)
- **OCR / AI Pipeline**: OpenCV (`opencv-python-headless`), Pillow, `pdf2image`, Poppler (`pdftoppm`), Tesseract OCR (`pytesseract`), NumPy, Pandas, Scikit-learn (`TfidfVectorizer` + `LogisticRegression` artifact in `ml_artifacts/doc_classifier.joblib`), `joblib`, and RapidFuzz *(with transparent `rule_keyword` fallback only when the model artifact is unavailable or OCR text is empty)*
- **Active Frontend**: React `19`, Vite `8`, React Router `7`, Firebase Authentication (`../Frontend/react-frontend`)

---

## Five-Role RBAC Hierarchy

| Role | Permissions & Restrictions |
| --- | --- |
| **`SUPER_ADMIN`** | Full system-level administration: create/manage/activate/deactivate `ADMIN` and operational accounts, manage `SYSTEM` and `OPERATIONAL` settings, view all claims/documents/audit logs, and make final claim decisions (`APPROVED`, `REJECTED`, `SETTLED`). **Cannot** create, promote, demote, or deactivate `SUPER_ADMIN` accounts over HTTP (CLI bootstrap only). |
| **`ADMIN`** | Operational administration: manage `CLAIMS_OFFICER`, `VERIFIER`, and `CLAIMANT` accounts, manage policyholders/policies/nominees, assign officers and verifiers, edit `OPERATIONAL` settings, view audit logs/reports, and make final claim decisions. **Cannot** view/modify `SUPER_ADMIN`, peer `ADMIN` accounts, own role, or `SYSTEM` settings. |
| **`CLAIMS_OFFICER`** | Access strictly assigned claims (`assigned_officer_id`), review documents, create follow-ups, and submit recommendations (`APPROVE`, `REJECT`, `REQUEST_DOCUMENTS`, `ESCALATE`). **Cannot** make final decisions or manage users/settings. |
| **`VERIFIER`** | Access strictly assigned verification tasks (`assigned_verifier_id`), inspect/download documents, re-run OCR, and submit human-reviewed verification results. **Cannot** upload documents, create follow-ups, recommend, change claim status, or make final decisions. |
| **`CLAIMANT`** | Self-service portal: public registration always assigns `CLAIMANT`; view own/nominee-linked policies and own claims, register claims against eligible policies, upload/download own documents. **Blocked** from internal staff remarks, raw verification endpoints, OCR endpoints, audit logs, and administrative routes. |

---

## Backend Setup & Execution (Windows)

### 1. Create / Activate Virtual Environment & Install Dependencies
```powershell
cd D:\ClaimSync\ClaimSync\Backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure `Backend\.env`
Copy `.env.example` to `.env` (never commit `.env` or any credentials):
```env
APP_NAME=ClaimSync API
APP_ENV=development
DEBUG=true
HOST=0.0.0.0
PORT=8000

CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
DATABASE_URL=postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/claimsync_db

FIREBASE_CREDENTIALS_PATH=firebase-service-account.json
FIREBASE_PROJECT_ID=YOUR_FIREBASE_PROJECT_ID

UPLOAD_DIR=uploads/documents
PROCESSED_DIR=uploads/processed
MAX_UPLOAD_SIZE_MB=10
ALLOWED_EXTENSIONS=pdf,jpg,jpeg,png

TESSERACT_CMD=C:\Program Files\Tesseract-OCR\tesseract.exe
POPPLER_PATH=C:\poppler\Library\bin
```

Place your Firebase Admin service-account JSON locally at `Backend\firebase-service-account.json` (gitignored). Without valid Firebase credentials, protected endpoints fail closed with HTTP `503`. All protected routes verify Firebase ID tokens with `check_revoked=True`.

### 3. PostgreSQL Database Schema (17 Tables)
All **17** tables use PostgreSQL `19` (`psycopg` v3):
- `roles` (`ADMIN`, `CLAIMS_OFFICER`, `VERIFIER`, `CLAIMANT`, `SUPER_ADMIN`)
- `users` *(no passwords stored in PostgreSQL)*
- `policyholders`, `policies`, `nominees`
- `claim_types`, `document_types`, `claim_type_document_requirements`
- `claims` *(includes `assigned_officer_id`, `assigned_verifier_id`, recommendation fields, and human-decision `CHECK` constraints)*
- `documents`, `ocr_results`, `extracted_fields`, `document_analysis`
- `verification_results` *(includes human reviewer metadata: `reviewed_by_user_id`, `reviewed_at`, `reviewer_notes`)*
- `claim_status_history`
- `audit_logs` *(append-only security and privileged action log with secret-key scrubbing)*
- `system_settings` *(persistent `SYSTEM` / `OPERATIONAL` settings)*

For a **fresh** database, create all 17 tables and seed lookup rows (idempotent):
```powershell
python -c "from database import get_engine, Base; import models; Base.metadata.create_all(bind=get_engine()); print('Tables:', len(Base.metadata.tables))"
python -m scripts.seed_lookups
```

For an **existing** 15-table pre-RBAC database, run the preflight backup checklist, apply the additive UP migration, and verify:
```powershell
powershell -ExecutionPolicy Bypass -File "scripts\phase1_live_migration_checklist.ps1"
& "C:\Program Files\PostgreSQL\19\bin\psql.exe" -h localhost -p 5432 -U postgres -d claimsync_db -v ON_ERROR_STOP=1 -f "migrations\001_phase1_five_role_rbac_up.sql"
powershell -ExecutionPolicy Bypass -File "scripts\phase1_live_migration_verify.ps1"
```

### 4. Bootstrap the First `SUPER_ADMIN` (One-Time Manual CLI)
Public Firebase registration **always** assigns `CLAIMANT` (never `ADMIN` or `SUPER_ADMIN`), and no HTTP endpoint can grant `SUPER_ADMIN`. After the dedicated account signs in once through the frontend so it syncs into PostgreSQL `users` (with a valid non-empty `firebase_uid` and `is_active = True`), promote it manually via CLI:
```powershell
cd D:\ClaimSync\ClaimSync\Backend
.\venv\Scripts\python.exe -m scripts.bootstrap_super_admin --email <VERIFIED_EMAIL> --confirm
```
The bootstrap script locks the `SUPER_ADMIN` role row (`SELECT ... FOR UPDATE`), updates the role and inserts a `SUPER_ADMIN_BOOTSTRAPPED` entry into `audit_logs` in a single transaction, rolls back cleanly on error, refuses duplicate `SUPER_ADMIN` creation unless `--allow-additional` is explicitly passed, and exits without creating duplicate audit entries if re-run on an already-`SUPER_ADMIN` account.

### 5. Run Backend Offline Tests
```powershell
cd D:\ClaimSync\ClaimSync\Backend
.\venv\Scripts\pytest.exe tests -v
```

### 6. Start Backend Server
```powershell
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```
- Health check: `http://127.0.0.1:8000/api/health`
- Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`

### 7. Start Active React Frontend
```powershell
cd D:\ClaimSync\ClaimSync\Frontend\react-frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

---

## API Route Modules

- `/api/auth` — `POST /register` (enforces `allow_public_registration`, blocks inactive accounts), `GET /me`
- `/api/customers` & `/api/policyholders` — role-scoped policyholder lookup; `ADMIN`/`SUPER_ADMIN` writes
- `/api/policies` — ownership-scoped policy viewing, claimant self-service `/link` (row-locked multi-field verification), `ADMIN`/`SUPER_ADMIN` writes
- `/api/nominees` — nominee privacy scoping, active `CLAIMANT`-only user linking, transactional `SUM(share_percentage) <= 100%`
- `/api/claims` — `DRAFT` & `SUBMITTED` workflow, completeness checklist, review queue, officer `/recommend`, state-machine `/status` (final decisions restricted to `SUPER_ADMIN`/`ADMIN`), staff-only `/{claim_identifier}/verification`
- `/api/documents` — secure PDF/JPG/JPEG/PNG upload (magic-byte check, bounded read, `max_upload_size_mb`, SHA-256 duplicates accepted & flagged, foreign IDs masked), OCR history, download (`X-Content-Type-Options: nosniff`), staff-only OCR re-run
- `/api/verification` — assignment-scoped `/run`, staff-only `/{claim_identifier}`, human review `/results/{result_id}/review` (preserves human-reviewed checks on re-run)
- `/api/followups` — role-scoped follow-up listing and staff creation (blocked for `VERIFIER`/`CLAIMANT`)
- `/api/admin`, `/api/users`, `/api/roles`, `/api/audit-logs`, `/api/settings`, `/api/dashboard/summary`, `/api/reports/summary`, `/api/reports/ml-evaluation` — hierarchy-enforced user/role management, dual officer+verifier claim assignment, merged audit log inspection, persistent `SYSTEM`/`OPERATIONAL` settings, and reporting

---

## Human Review & Final Claim Decision Process

1. **Claimant** registers a claim against an owned or nominee-linked policy and uploads supporting documents.
2. **OCR & ML pipeline** extracts text, classifies document type, extracts fields, computes completeness, and raises duplicate/mismatch flags (decision-support only).
3. **Verifier** (assigned via `assigned_verifier_id`) inspects documents, re-runs OCR if needed, and records human verification reviews (`reviewed_by_user_id`, `reviewed_at`, `reviewer_notes`).
4. **Claims Officer** (assigned via `assigned_officer_id`) reviews evidence, requests missing documents/follow-ups, and submits a recommendation (`APPROVE`, `REJECT`, `REQUEST_DOCUMENTS`, `ESCALATE`).
5. **`ADMIN` or `SUPER_ADMIN`** records the final human decision (`APPROVED`, `REJECTED`, or `SETTLED`) with `decided_by_user_id`, `decided_at`, and `decision_reason`.

---

## Limitations & External Tools

- **Tesseract OCR** and **Poppler (`pdftoppm`)** must be installed locally for real OCR on images and PDFs. If missing, uploads still succeed and record `ocr_status = 'FAILED'` with a clear error message instead of fabricating OCR text.
- **Firebase Admin SDK** requires a local `firebase-service-account.json` matching the frontend Firebase project; without it, protected routes fail closed with HTTP `503`.
- **Synthetic academic ML corpus**: `ml_artifacts/doc_classifier.joblib` (TF-IDF + LogisticRegression, reproducible via `python scripts\train_classifier.py`) is trained on a small curated synthetic corpus (`72` samples: `54` train / `18` test across 6 classes). Evaluation metrics in `ml_artifacts/evaluation_report.json` reflect that small synthetic split and **must not** be presented as real-world insurance accuracy.
- **Production DB privilege note**: Local development connects as the `postgres` role; production deployments should use a dedicated least-privilege PostgreSQL role with `SELECT, INSERT` only on `audit_logs` (see comments in `migrations/001_phase1_five_role_rbac_up.sql`).
