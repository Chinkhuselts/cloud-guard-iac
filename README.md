# CloudGuard IaC — AI-Powered Cloud Security Configuration Reviewer

CloudGuard IaC helps developers and cloud security engineers detect insecure **AWS Terraform** configurations before deployment using deterministic **Checkov** scanning, a version-controlled **CIS AWS Foundations Benchmark** mapping catalogue, and consent-gated **Gemini AI** remediation guidance.

---

## Architecture Overview

1. **Frontend (React + TypeScript + Tailwind CSS)**
   - Enterprise dark-navy sidebar (`#0B1220`) paired with a clean light workspace (`#F8FAFC`).
   - Seven modules: **Dashboard**, **New Scan**, **Scan History** (with two-scan comparison), **Findings** (with Finding Details & remediation tracking), **CIS Compliance**, **Reports** (CSV/JSON/Print), and **Settings**.
2. **Application Backend (Node.js + Express + SQLite)**
   - Entry point: `server.ts` (serves `/api/*` via Express and mounts Vite middleware in dev or `dist/` in production).
   - Validates and extracts `.tf`, `.tf.json`, and `.zip` uploads inside ephemeral temporary directories with strict path-traversal protection and automatic cleanup.
   - Connects strictly to the Python FastAPI Checkov scanner service via `SCANNER_API_URL` (returns `503` when offline; never fabricates results).
   - Stores **scan metadata, finding states, and remediation notes only** in SQLite—uploaded Terraform source code is not persisted to disk by default.
   - Redacts secrets, tokens, passwords, and private keys server-side before requesting explicit user consent and calling `gemini-4-hydrogen` via `@google/genai`.
3. **Deterministic Security Scanner (`scanner-service/` — Python FastAPI + Checkov)**
   - Isolated REST service exposing `GET /health` and `POST /scan`.
   - Executes Checkov deterministically with `shell=False`, strict timeout guards, and separate reporting of `failedChecks`, `passedChecks`, `parsingErrors`, and `unsupportedResources`.

---

## Running the Application

### Option A: Docker Compose (`SCANNER_API_URL=http://scanner:8000`)

```bash
export GEMINI_API_KEY="your-gemini-api-key"
docker compose up --build
```

- Web UI & Node.js API: `http://localhost:3000`
- FastAPI Checkov Scanner: `http://localhost:8000/health`

### Option B: Direct Local Execution (`SCANNER_API_URL=http://127.0.0.1:8000`)

**Terminal 1 — Python FastAPI Checkov Scanner Service:**

```bash
cd scanner-service
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Verify scanner health:

```bash
curl http://127.0.0.1:8000/health
```

**Terminal 2 — Node.js Backend + React Frontend:**

Ensure `.env` (or your shell environment) sets:

```env
SCANNER_API_URL="http://127.0.0.1:8000"
SCANNER_TIMEOUT_MS="45000"
SQLITE_DB_PATH="./data/cloudguard.db"
```

Then start the full-stack server (must be started with `npm run dev` / `tsx server.ts`, not standalone `vite`, so `/api/*` routes are served by Express):

```bash
npm install
npm run dev
```

Verify full-stack health:

```bash
curl http://127.0.0.1:3000/api/health
```

---

## Running Tests

### Node.js Security & Integration Tests

```bash
npm test
```

### Python FastAPI + Checkov Scanner Tests

```bash
cd scanner-service
PYTHONPATH=. .venv/bin/pytest tests/test_scanner.py -v
```
