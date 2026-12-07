# CloudGuard IaC

CloudGuard IaC is an AWS Terraform security review application. It combines deterministic [Checkov](https://www.checkov.io/) scanning, a versioned CIS AWS Foundations Benchmark mapping catalogue, scan history and remediation tracking, and optional Gemini-assisted finding analysis.

> **Scope:** The current scanner integration is designed for AWS Terraform (`.tf` and `.tf.json`). Resources outside the supported AWS Terraform scope are reported as unsupported rather than being treated as passing checks.

![Dashboard](cloudguard-ss-1.png)

## Features

- **Terraform scanning:** Upload Terraform files or a ZIP archive. The backend validates uploads and paths, then sends validated files to the separate Python Checkov service.
- **Deterministic results:** Checkov returns failed checks, passed checks, parsing errors, unsupported resources, and scanner version information. If the scanner is unavailable, the application reports the failure; it does not invent scan results.
- **CIS mapping:** Findings are mapped against the project's version-controlled CIS AWS Foundations Benchmark catalogue. The UI supports the benchmark versions defined by the application.
- **Scan management:** Per-session scan history, scan comparison, finding details, remediation status and notes, compliance views, and CSV/JSON report export.
- **Dashboard:** Scan totals, outcomes, findings by severity, remediation status, recent activity, and scan trends.
- **Optional AI analysis:** Gemini-assisted finding analysis is server-side, uses secret redaction, and requires explicit user consent before analysis.

## Architecture

```text
Browser
  │
  ▼
CloudGuard application (React + TypeScript)
  │
  ▼
Node.js + Express backend
  ├── Guest-session validation and data ownership checks
  ├── SQLite metadata, findings, sessions, and remediation state
  ├── Upload validation and temporary-file handling
  ├── Optional server-side Gemini analysis
  │
  └── SCANNER_API_URL + Bearer token
          │
          ▼
    Python FastAPI scanner service
          │
          ▼
        Checkov
```

The main application and the Python scanner are separate components. The scanner can run as a local Docker Compose service or as an independently deployed Google Cloud Run service.

### Main application

- Frontend: React, TypeScript, Vite, and Tailwind CSS.
- Backend: Node.js 22, Express, and TypeScript (`server.ts`).
- Database: SQLite. The default database path is `./data/cloudguard.db`.
- Uploaded Terraform source is handled in memory and temporary directories; scan metadata and workflow information are stored in SQLite. Source code is not persisted to the database by default.

### Checkov scanner

- Location: `scanner-service/`.
- Runtime: Python 3.11, FastAPI, Uvicorn, and Checkov.
- Endpoints: `GET /health` and `POST /scan`.
- The scanner runs Checkov with `shell=False`, a scan timeout, and temporary working directories.
- `GET /health` reports scanner health and Checkov version. `POST /scan` requires Bearer-token authentication in production when `SCANNER_API_TOKEN` is configured; production mode refuses scan requests if the token is missing.

## Multi-user privacy and guest sessions

CloudGuard currently uses **server-managed guest sessions**, not registered user accounts or Google Sign-In.

- On first use, the frontend initializes a guest session through `POST /api/session`.
- The server generates a cryptographically random session token and stores only its SHA-256 hash in SQLite.
- The raw token is held in an `HttpOnly` cookie, not in `localStorage` or frontend JavaScript.
- Guest sessions expire after seven days by default.
- The server resolves the session and derives the record owner on every protected request. It does not trust a user ID supplied by the browser.
- Scans, findings, passed checks, scan issues, reports, and dashboard calculations are scoped to that owner.
- Cross-session attempts to read, update, compare, export, or delete another session's records are rejected.
- Cookie-authenticated state-changing requests are checked against the request `Origin`/`Referer` where those headers are present.

### Guest-session limitations

A guest session belongs to a browser profile, not to a verified person. Clearing site cookies, using another browser, or switching devices creates a new guest identity. Guest scan history does not automatically follow a person across browsers or devices. Account-based sign-in would be required for that behavior.

### Existing records from before session isolation

The ownership migration adds nullable `owner_id` columns without deleting or assigning old records to a new guest. Existing rows whose `owner_id` is `NULL` remain unavailable to ordinary guest sessions. They are not automatically attributed to a user.

### Administrative aggregate endpoint

`GET /api/admin/stats` is a separate, optional endpoint protected by the server-side `ADMIN_API_TOKEN` Bearer secret. It returns application-wide aggregate statistics, not ordinary user dashboard data. If `ADMIN_API_TOKEN` is not configured, this endpoint is disabled and returns `503`.

`ADMIN_API_TOKEN` is **not required for normal CloudGuard use** and does not create user accounts or a role-based admin UI. Never put it in frontend code. Ordinary guest dashboards remain user-scoped without it.

## Configuration

Copy `.env.example` to `.env` for direct local development and set only the values needed for your environment. Do not commit `.env` or real secrets.

| Variable | Purpose | Notes |
|---|---|---|
| `SCANNER_API_URL` | Base URL of the Python scanner | Required for a separately hosted scanner. Use the URL only, without `/health` or `/scan`. |
| `SCANNER_TIMEOUT_MS` | Scanner HTTP timeout | Defaults to `45000` ms; the client caps the configured value at 180 seconds. |
| `SCANNER_API_TOKEN` | Shared Bearer token between backend and scanner | Use the same secret value on both services. Keep it server-side. Production scanner requests require it. |
| `SQLITE_DB_PATH` | SQLite database file path | Defaults to `./data/cloudguard.db`. Use durable storage for this file. |
| `GEMINI_API_KEY` | Server-side Gemini API key | Needed only for Gemini-assisted analysis. Configure it as a server secret. |
| `ADMIN_API_TOKEN` | Protects `/api/admin/stats` | Optional. Not needed for normal users or per-session dashboards. |

### Scanner URL examples

| Runtime | `SCANNER_API_URL` |
|---|---|
| Docker Compose | `http://scanner:8000` (set by the Compose service configuration) |
| Direct local development | `http://127.0.0.1:8000` |
| Google Cloud Run scanner | The deployed scanner's HTTPS base URL, for example `https://cloudguard-scanner-xxxxx.run.app` |

The hostname `scanner` resolves only inside the Docker Compose network. Do not use `http://scanner:8000` in Google AI Studio Secrets or another external hosting environment. Do not use the main CloudGuard application URL as the scanner URL.

## Run locally with Docker Compose

Docker Compose starts the Node.js application and the Python Checkov scanner on the same Docker network. It configures the app's scanner URL as `http://scanner:8000` and waits for the scanner health check.

```bash
# Optional: enable Gemini-assisted analysis
export GEMINI_API_KEY="your-gemini-api-key"

docker compose up --build -d
```

Open:

- CloudGuard UI and API: <http://localhost:3000>
- Scanner health: <http://localhost:8000/health>
- Backend health: <http://localhost:3000/api/health>

Useful commands:

```bash
docker compose ps
docker compose logs -f app scanner
docker compose down
```

The Compose file uses a named Docker volume (`cloudguard_data`) for the SQLite database at `/app/data/cloudguard.db`, so the database is retained when containers are recreated. `docker compose down -v` also removes the named volume and its data; use that only when you intend to delete local data.

## Run locally without Docker

Use two terminals.

### 1. Start the Python scanner

```bash
cd scanner-service
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
PYTHONPATH=. .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Check the scanner:

```bash
curl http://127.0.0.1:8000/health
```

### 2. Start the application

From the repository root, create a local `.env` file and configure:

```env
SCANNER_API_URL=http://127.0.0.1:8000
SCANNER_TIMEOUT_MS=45000
SQLITE_DB_PATH=./data/cloudguard.db
# Optional:
GEMINI_API_KEY=your-gemini-api-key
```

Then run the full-stack Node.js server (do not run Vite standalone; the Express API is served by `server.ts`):

```bash
npm install
npm run dev
```

Open <http://localhost:3000> and check <http://localhost:3000/api/health>.

For direct local scanner development, `SCANNER_API_TOKEN` can be omitted. If you configure a token on the scanner, configure the same value on the Node.js backend.

## Deploy the Python scanner to Google Cloud Run

The repository includes `scripts/deploy-scanner.sh` and the npm script `deploy:scanner`. This deploys **the scanner service only**; it does not deploy the main CloudGuard application.

Prerequisites:

- Google Cloud project with billing enabled.
- Google Cloud CLI (`gcloud`) installed and authenticated.
- Access to enable Cloud Run, Cloud Build, Artifact Registry, and Secret Manager APIs.
- Permission to deploy Cloud Run services, enable APIs, create/access Secret Manager secrets, and grant the scanner service account Secret Manager access.
- Node.js/npm and the repository checkout (the npm command invokes the shell script).

From the repository root, authenticate and select your project:

```bash
gcloud auth login
gcloud config set project YOUR_GCP_PROJECT_ID
```

Deploy the scanner (example region: `europe-west1`):

```bash
PROJECT_ID=YOUR_GCP_PROJECT_ID CLOUD_RUN_REGION=europe-west1 npm run deploy:scanner
```

The script:

1. Checks that `gcloud` is installed, an account is active, and `scanner-service/Dockerfile` exists.
2. Enables the required Google Cloud APIs if they are not already enabled.
3. Creates or reuses the Secret Manager secret `cloudguard-scanner-api-token`.
4. Creates a cryptographically random 256-bit token only if that secret has no enabled version. It does not print the token or overwrite an existing enabled version.
5. Grants the scanner service account access to the secret.
6. Deploys `scanner-service/` to Cloud Run on port `8000`, with the token injected from Secret Manager.
7. Prints the deployed scanner URL and checks that `/health` is reachable and unauthenticated `POST /scan` is rejected.

The deployment script currently deploys the scanner with unauthenticated Cloud Run invocation enabled so the HTTPS endpoint is reachable by the application. The scanner's `POST /scan` endpoint is separately protected by the shared Bearer token. The `/health` endpoint is intentionally available for health checks.

### Configure the main CloudGuard application

After deployment, the script prints a URL similar to:

```text
https://cloudguard-scanner-xxxxx.run.app
```

In the server-side environment or **Google AI Studio → Settings → Secrets** for the CloudGuard application, set:

```env
SCANNER_API_URL=https://YOUR_DEPLOYED_SCANNER_URL
SCANNER_TIMEOUT_MS=45000
SCANNER_API_TOKEN=THE_SECRET_VALUE_FROM_SECRET_MANAGER
```

Do not append `/health` or `/scan` to `SCANNER_API_URL`. The backend constructs those endpoint paths. Replace any old `http://scanner:8000` secret; a runtime secret can override `.env` values.

To retrieve the generated token in Cloud Shell for copying into the backend's secret configuration:

```bash
gcloud secrets versions access latest \
  --secret=cloudguard-scanner-api-token \
  --project=YOUR_GCP_PROJECT_ID
```

Treat the output as a password: copy it directly into the backend's server-side secret configuration, do not paste it into source files, commits, chat messages, or logs. The Cloud Run scanner already receives the same Secret Manager value through its service configuration.

If the deployed scanner URL or token changes, update the backend secrets to match and restart/re-publish the backend so the new values are injected into its runtime.

### Verify the deployed scanner and backend

```bash
curl https://YOUR_DEPLOYED_SCANNER_URL/health
```

The scanner health response should report `status: "ok"`, `engine: "checkov"`, and a Checkov version.

Check the main application's backend health endpoint:

```text
https://YOUR_CLOUDGUARD_APP_URL/api/health
```

It reports backend status and scanner connectivity/configuration. Then run a real Terraform scan in the UI. Do not consider the integration complete solely because the health endpoint responds; verify an authenticated `POST /scan` through the application.

## API endpoints (selected)

| Endpoint | Purpose | Access |
|---|---|---|
| `GET /api/health` | Backend, scanner, AI, and storage health | Health information; no guest session required |
| `GET /api/session` | Check the current guest session | Session cookie |
| `POST /api/session` | Create or reuse a guest session | Same-origin request checks |
| `DELETE /api/session` | Revoke the current guest session | Same-origin request checks |
| `GET /api/dashboard` | Current guest's dashboard metrics and trends | Valid guest session |
| `/api/scans` | Create/list/read/delete scans | Valid guest session; records scoped to owner |
| `/api/findings` | List/read/update findings | Valid guest session; records scoped to owner |
| `/api/reports/:scanId/export` | Export a scan report | Valid owning guest session |
| `GET /api/admin/stats` | Application-wide aggregate statistics | `Authorization: Bearer <ADMIN_API_TOKEN>` |

The Python scanner exposes:

| Endpoint | Purpose | Access |
|---|---|---|
| `GET /health` | Checkov engine health and version | Public health check |
| `POST /scan` | Run an actual Checkov scan | Bearer token required in production |

## Tests and checks

### Node.js tests, type-check, and frontend build

From the repository root:

```bash
npm test
npm run lint
npm run build
```

### Python scanner tests

```bash
cd scanner-service
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
PYTHONPATH=. .venv/bin/pytest tests/test_scanner.py -v
```

The test suites cover scanner behavior and authentication, upload/path validation, guest-session creation, cross-session access denial, report isolation, per-session dashboard metrics, CSRF checks, and legacy-row isolation.

## Data storage and production deployment considerations

- SQLite defaults to `./data/cloudguard.db` unless `SQLITE_DB_PATH` is set.
- The supplied Docker Compose configuration mounts a named persistent volume for the database.
- **Do not assume a local SQLite file is durable or shared on an ephemeral/serverless host.** The scanner deployment script deploys only the scanner; it does not configure durable storage for the main application. Before running the main application on Cloud Run or another multi-instance/ephemeral platform, configure supported persistent storage or move the application database to a managed database. Multiple instances must share one consistent data store for sessions and scan history to work correctly.
- Guest sessions are browser-scoped and expire after seven days by default. They are not a substitute for account authentication.
- Keep all API keys and tokens on the server. Never put `GEMINI_API_KEY`, `SCANNER_API_TOKEN`, or `ADMIN_API_TOKEN` in frontend variables or commit them to Git.

## Repository layout

```text
.
├── scanner-service/       # FastAPI + Checkov scanner and Python tests
├── scripts/                # Cloud Run scanner deployment script
├── src/
│   ├── components/         # Shared React components
│   ├── views/              # Application views
│   ├── server/             # Express API, sessions, SQLite, scanner client
│   └── shared/             # Shared types and CIS catalogue
├── tests/                  # Node.js security and integration tests
├── fixtures/               # Secure and intentionally insecure AWS Terraform examples
├── Dockerfile              # Main Node.js application image
├── docker-compose.yml      # Local app + scanner stack
├── package.json
└── README.md
```

## License

No license file is currently declared in this repository. Unless a license is added, do not assume the source is licensed for unrestricted reuse or redistribution.
