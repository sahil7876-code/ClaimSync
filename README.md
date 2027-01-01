# ClaimSync

**AI-Powered Life Insurance Claims Management & Intelligent Document Verification System**  
*(MES IMCC FY MCA Project)*

ClaimSync streamlines life insurance claim processing with centralized policyholder, policy, nominee, claim, and document management under a **five-role RBAC hierarchy** (`SUPER_ADMIN`, `ADMIN`, `CLAIMS_OFFICER`, `VERIFIER`, `CLAIMANT`), backed by explainable AI-assisted document processing (OpenCV preprocessing, Tesseract OCR, Poppler PDF rendering, Scikit-learn TF-IDF + LogisticRegression classification, regex field extraction, and RapidFuzz matching).

> **Decision-support only:** AI checks never automatically approve, reject, or settle a claim, and OCR output alone is never treated as proof of document authenticity. Final claim decisions (`APPROVED`, `REJECTED`, `SETTLED`) remain strictly under authorized human control (**`SUPER_ADMIN`** and **`ADMIN`** only), enforced by backend RBAC, state-machine validation, and PostgreSQL constraints.

---

## Architecture Overview

| Layer | Technology | Location |
| --- | --- | --- |
| **Backend API** | Python `3.14+`, FastAPI, Uvicorn, Pydantic, SQLAlchemy 2.x | `Backend/` |
| **Database** | PostgreSQL `19` (`psycopg` v3 driver) — **17-table schema** | Local PostgreSQL instance (`claimsync_db`) |
| **Authentication** | Firebase Authentication (frontend) + Firebase Admin SDK (backend verification with `check_revoked=True`) | `Frontend/react-frontend/src/firebase.js`, `Backend/services/firebase_auth.py` |
| **Audit & Settings** | Append-only `audit_logs` + persistent `system_settings` (`SYSTEM` vs `OPERATIONAL` scope) | `Backend/services/audit.py`, `Backend/routes/admin.py` |
| **OCR & Image Pipeline** | OpenCV (`opencv-python-headless`), Pillow, `pdf2image`, Poppler (`pdftoppm`), Tesseract OCR (`pytesseract`), NumPy | `Backend/services/ocr.py` |
| **Classification & Verification** | Scikit-learn (`TfidfVectorizer` + `LogisticRegression`), `joblib`, Pandas, RapidFuzz | `Backend/services/classification.py`, `Backend/services/extraction.py`, `Backend/services/verification.py` |
| **Active Frontend UI** | React `19`, Vite `8`, React Router `7` | `Frontend/react-frontend/` |

### Five-Role RBAC Hierarchy

| Role | Scope & Permissions |
| --- | --- |
| **`SUPER_ADMIN`** | Full system-level administration: create/manage/activate/deactivate `ADMIN` and operational accounts, manage `SYSTEM` and `OPERATIONAL` settings, view all claims/documents/audit logs, make final claim decisions (`APPROVED`, `REJECTED`, `SETTLED`). **Cannot** create/promote/modify `SUPER_ADMIN` via HTTP APIs (CLI bootstrap only). |
| **`ADMIN`** | Operational administration: manage `CLAIMS_OFFICER`, `VERIFIER`, and `CLAIMANT` accounts, manage policyholders/policies/nominees, assign officers & verifiers, edit `OPERATIONAL` settings, view audit logs/reports, make final claim decisions. **Cannot** view/modify `SUPER_ADMIN`, peer `ADMIN` accounts, own role, or `SYSTEM` settings. |
| **`CLAIMS_OFFICER`** | Access strictly assigned claims (`assigned_officer_id`), review documents, create follow-ups, submit recommendations (`APPROVE`, `REJECT`, `REQUEST_DOCUMENTS`, `ESCALATE`). **Cannot** make final decisions or manage users/settings. |
| **`VERIFIER`** | Access strictly assigned verification tasks (`assigned_verifier_id`), inspect/download documents, re-run OCR, submit human-reviewed verification results. **Cannot** upload files, create follow-ups, recommend, change claim status, or make final decisions. |
| **`CLAIMANT`** | Self-service portal: public registration always assigns `CLAIMANT`; view own/nominee-linked policies and own claims, register claims against eligible policies, upload/download own documents. **Blocked** from internal staff remarks, raw verification endpoints, OCR endpoints, audit logs, and admin pages. |

---

## Project Structure

```text
ClaimSync/
├── README.md
├── .gitignore
├── Backend/
│   ├── main.py                     # FastAPI entry point & CORS setup
│   ├── database.py                 # Lazy SQLAlchemy PostgreSQL engine
│   ├── models.py                   # 17 SQLAlchemy ORM models
│   ├── schemas.py                  # Pydantic request/response schemas
│   ├── requirements.txt            # Python dependencies
│   ├── .env.example                # Safe environment variable template
│   ├── migrations/
│   │   ├── 001_phase1_five_role_rbac_up.sql
│   │   └── 001_phase1_five_role_rbac_down.sql
│   ├── routes/                     # Auth, customers, policies, nominees, claims, documents, verification, admin
│   ├── services/                   # Firebase auth/RBAC, audit, OCR, ML classification, extraction, verification
│   ├── utils/                      # Secure upload validation & ownership/completeness helpers
│   ├── scripts/
│   │   ├── seed_lookups.py                 # Idempotent lookup seed (5 roles + claim/doc types)
│   │   ├── bootstrap_admin.py              # Legacy CLI to promote initial ADMIN
│   │   ├── bootstrap_super_admin.py        # Hardened one-time CLI to promote initial SUPER_ADMIN
│   │   ├── phase1_live_migration_checklist.ps1
│   │   ├── phase1_live_migration_verify.ps1
│   │   └── train_classifier.py             # Reproducible Scikit-learn training & evaluation script
│   ├── ml_artifacts/               # Trained classifier artifact & evaluation report
│   ├── demo_docs/                  # Watermarked synthetic demo PDF/PNG files (no real data)
│   └── tests/                      # Offline unit, RBAC hierarchy & security regression tests (pytest)
└── Frontend/
    └── react-frontend/             # Active React + Vite frontend
        ├── package.json
        ├── package-lock.json
        └── src/                    # Pages, components, context/AuthContext.jsx, context/useAuth.js, permissions.js
```

> **Note:** Always run frontend commands inside `Frontend/react-frontend/`. The root-level `react-frontend/` directory is an older copy containing no unique files, and root `Database/` contains legacy SQL documentation.

---

## Prerequisites (Windows)

| Tool | Tested / Recommended Version | Notes |
| --- | --- | --- |
| **Python** | `3.14.7` (or `3.12+`) | Use `Backend\venv` for all Python commands. |
| **Node.js & npm** | Node `20+` LTS (npm `10+`) | Required for `Frontend\react-frontend`. |
| **PostgreSQL** | PostgreSQL `19` | Default port `5432`, database `claimsync_db`. |
| **Tesseract OCR** | `5.5.x` for Windows | Needed for text extraction from images and scanned PDFs. |
| **Poppler** | `26.x` (Windows release) | Needed by `pdf2image` (`pdftoppm.exe`) for PDF OCR. |
| **Firebase Project** | Firebase Auth + Admin SDK | Project ID configured locally via `Backend\.env`. |

---

## 1. PostgreSQL Database Setup

1. Ensure the PostgreSQL Windows service (e.g., `postgresql-x64-19`) is **Running**.
2. Create an empty database (for fresh installations only):

   ```sql
   CREATE DATABASE claimsync_db;
   ```

3. For a **fresh** database, create all 17 tables and seed the 5 roles + lookup data:

   ```powershell
   cd D:\ClaimSync\ClaimSync\Backend
   .\venv\Scripts\activate
   python -c "from database import get_engine, Base; import models; Base.metadata.create_all(bind=get_engine()); print('Tables:', len(Base.metadata.tables))"
   python -m scripts.seed_lookups
   ```

4. For an **existing** 15-table pre-RBAC database, apply the versioned additive migration **after** taking a verified backup:

   ```powershell
   powershell -ExecutionPolicy Bypass -File "Backend\scripts\phase1_live_migration_checklist.ps1"
   & "C:\Program Files\PostgreSQL\19\bin\psql.exe" -h localhost -p 5432 -U postgres -d claimsync_db -v ON_ERROR_STOP=1 -f "Backend\migrations\001_phase1_five_role_rbac_up.sql"
   powershell -ExecutionPolicy Bypass -File "Backend\scripts\phase1_live_migration_verify.ps1"
   ```

### 17 Database Tables
- `roles` (`ADMIN`, `CLAIMS_OFFICER`, `VERIFIER`, `CLAIMANT`, `SUPER_ADMIN`)
- `users` *(no passwords stored in PostgreSQL)*
- `policyholders`, `policies`, `nominees`
- `claim_types`, `document_types`, `claim_type_document_requirements`
- `claims` *(includes `assigned_officer_id`, `assigned_verifier_id`, recommendation fields, and human-decision constraints)*
- `documents`, `ocr_results`, `extracted_fields`, `document_analysis`
- `verification_results` *(includes human reviewer metadata)*
- `claim_status_history`
- `audit_logs` *(append-only security & privileged action log; JSONB metadata sanitized against secrets)*
- `system_settings` *(persistent `SYSTEM` / `OPERATIONAL` settings)*

---

## 2. Backend & Environment Setup (Windows)

```powershell
cd D:\ClaimSync\ClaimSync\Backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

Edit `Backend\.env` locally (never commit `.env` or Firebase keys):
- `DATABASE_URL=postgresql+psycopg://postgres:<YOUR_PASSWORD>@localhost:5432/claimsync_db`
- `FIREBASE_CREDENTIALS_PATH=firebase-service-account.json`
- `FIREBASE_PROJECT_ID=<YOUR_FIREBASE_PROJECT_ID>`
- `CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173`
- `TESSERACT_CMD=C:\Program Files\Tesseract-OCR\tesseract.exe` *(optional if on `PATH`)*
- `POPPLER_PATH=C:\poppler\Library\bin` *(optional if on `PATH`)*

### Persistent System Settings (`system_settings`)
| Key | Scope | Editable By | Behavior |
| --- | --- | --- | --- |
| `ocr_confidence_threshold` | `OPERATIONAL` | `ADMIN`, `SUPER_ADMIN` | Integer `0..100` (default `75`) used in verification flagging |
| `auto_followup_days` | `OPERATIONAL` | `ADMIN`, `SUPER_ADMIN` | Integer `1..90` (default `7`) |
| `allow_public_registration` | `SYSTEM` | `SUPER_ADMIN` only | Boolean (default `true`); blocks **new** public sign-ups (`403`) while allowing existing active users to sign in |
| `max_upload_size_mb` | `SYSTEM` | `SUPER_ADMIN` only | Integer `1..50` (default `10`); enforced server-side on `/api/documents/upload` |
| `enforce_token_revocation` | `SYSTEM` | `SUPER_ADMIN` only | Boolean (default `true`); backend always passes `check_revoked=True` (fail-closed) |

### One-Time `SUPER_ADMIN` Bootstrap (CLI Only)
Public registration always assigns `CLAIMANT`. After a dedicated account signs in via Firebase and syncs to PostgreSQL, promote it manually via CLI (requires explicit `--confirm`; never run with `--allow-additional` for the initial bootstrap):

```powershell
cd D:\ClaimSync\ClaimSync\Backend
.\venv\Scripts\python.exe -m scripts.bootstrap_super_admin --email <VERIFIED_EMAIL> --confirm
```

---

## 3. Running the Application (Two Terminals)

### Terminal 1 — FastAPI Backend
```powershell
cd D:\ClaimSync\ClaimSync\Backend
.\venv\Scripts\activate
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

### Terminal 2 — React / Vite Frontend
```powershell
cd D:\ClaimSync\ClaimSync\Frontend\react-frontend
npm install
npm run dev
```

| Service | URL |
| --- | --- |
| **Frontend (React / Vite)** | `http://localhost:5173` |
| **Backend API Base** | `http://127.0.0.1:8000` |
| **Health Check** | `http://127.0.0.1:8000/api/health` |
| **Swagger / OpenAPI Docs** | `http://127.0.0.1:8000/docs` |

---

## 4. Testing, Lint & Production Build

```powershell
# Backend offline test suite (no live DB or Firebase required)
cd D:\ClaimSync\ClaimSync\Backend
.\venv\Scripts\pytest.exe tests -v

# Frontend ESLint & production build
cd D:\ClaimSync\ClaimSync\Frontend\react-frontend
npm run lint
npm run build
```

---

## 5. OCR & Machine Learning Limitations

- **Synthetic academic dataset:** `Backend/ml_artifacts/doc_classifier.joblib` (TF-IDF + LogisticRegression) is trained on a curated synthetic corpus of **72 samples** (`54` train / `18` test across 6 classes) via `Backend/scripts/train_classifier.py`. Evaluation metrics in `Backend/ml_artifacts/evaluation_report.json` reflect that small synthetic split and **must not** be presented as real-world production accuracy.
- **No autonomous claim decisions:** OCR extraction and ML classification act strictly as decision support. Human reviewers (`VERIFIER`, `CLAIMS_OFFICER`) review flags and recommend actions; only `ADMIN` and `SUPER_ADMIN` can record `APPROVED`, `REJECTED`, or `SETTLED`.
- **External binary dependency:** If Tesseract OCR or Poppler is unavailable, uploads still succeed and persist `ocr_status = 'FAILED'` with a clear error message rather than fabricating OCR text.
- **Synthetic demo documents:** Use only watermarked files from `Backend/demo_docs/` during demonstrations.

---

## 6. Academic Demonstration Sequence

1. **Login as `SUPER_ADMIN`** — Show System Administration dashboard, `Admin & Users`, `SYSTEM` vs `OPERATIONAL` settings, and Audit Log.
2. **Demonstrate User & Role Management** — Show `SUPER_ADMIN` ability to manage `ADMIN` accounts (and confirm `SUPER_ADMIN` cannot be created over HTTP).
3. **Login as `ADMIN`** — Show Operational Dashboard, confirm `SUPER_ADMIN` accounts and `SYSTEM` settings are hidden/restricted, assign a `CLAIMS_OFFICER` and `VERIFIER` to a claim, and demonstrate final human decision controls.
4. **Login as `CLAIMS_OFFICER`** — Show assigned claims only, document review, follow-up request, and recommendation submission (no final approve/reject/settle button).
5. **Login as `VERIFIER`** — Show assigned verification tasks only, document inspection, OCR re-run, and human review submission (no upload or decision controls).
6. **Login as `CLAIMANT`** — Show `My Dashboard`, `My Policies`, `My Claims`, direct URL restriction on `/users` and `/settings`, and ownership isolation.
7. **Demonstrate OCR & Document Classification** — Upload a synthetic file from `Backend/demo_docs/` and inspect OCR confidence, classification label, extracted fields, and duplicate/mismatch flags.
8. **Review Audit Logs & Claim Status History** — Confirm every privileged action, recommendation, verification review, assignment, and decision is recorded without secrets.

---

## Security Notes

- Never commit `Backend/.env`, `firebase-service-account.json`, `Backend/venv/`, `Frontend/react-frontend/node_modules/`, `Backend/uploads/`, or `.dump` backups.
- For production deployment, create a least-privilege PostgreSQL role with `SELECT, INSERT` only on `audit_logs` (commented at the bottom of `001_phase1_five_role_rbac_up.sql`).
