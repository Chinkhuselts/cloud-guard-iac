#!/usr/bin/env bash
set -euo pipefail

# Independent Cloud Run deployment script for CloudGuard Python Checkov Scanner.
# Usage:
#   PROJECT_ID=ibm-api-hub-4002 CLOUD_RUN_REGION=europe-west1 npm run deploy:scanner

SECRET_NAME="cloudguard-scanner-api-token"
SCANNER_SERVICE_NAME="${SCANNER_SERVICE_NAME:-cloudguard-scanner}"
CLOUD_RUN_REGION="${CLOUD_RUN_REGION:-europe-west1}"

if ! command -v gcloud >/dev/null 2>&1; then
  echo "ERROR: Google Cloud CLI (gcloud) is not installed or not in PATH." >&2
  echo "Install it from https://cloud.google.com/sdk/docs/install and re-run." >&2
  exit 1
fi

ACTIVE_ACCOUNT="$(gcloud auth list --filter='status:ACTIVE' --format='value(account)' | head -n 1 || true)"
if [[ -z "${ACTIVE_ACCOUNT}" ]]; then
  echo "ERROR: Google Cloud CLI is not authenticated. Run 'gcloud auth login' first." >&2
  exit 1
fi

PROJECT_ID="${PROJECT_ID:-${GOOGLE_CLOUD_PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}}"
if [[ -z "${PROJECT_ID}" || "${PROJECT_ID}" == "(unset)" ]]; then
  echo "ERROR: PROJECT_ID is not set and no default gcloud project is configured." >&2
  echo "Run: PROJECT_ID=<your-gcp-project-id> CLOUD_RUN_REGION=${CLOUD_RUN_REGION} npm run deploy:scanner" >&2
  exit 1
fi

if [[ ! "${PROJECT_ID}" =~ ^[a-z][a-z0-9-]{4,61}[a-z0-9]$ ]]; then
  echo "ERROR: Invalid GCP PROJECT_ID format: ${PROJECT_ID}" >&2
  exit 1
fi

if [[ ! "${CLOUD_RUN_REGION}" =~ ^[a-z]+-[a-z]+[0-9]+$ ]]; then
  echo "ERROR: Invalid CLOUD_RUN_REGION format: ${CLOUD_RUN_REGION}" >&2
  exit 1
fi

if [[ ! "${SCANNER_SERVICE_NAME}" =~ ^[a-z][a-z0-9-]{0,61}[a-z0-9]$ ]]; then
  echo "ERROR: Invalid SCANNER_SERVICE_NAME format: ${SCANNER_SERVICE_NAME}" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SCANNER_DIR="${REPO_ROOT}/scanner-service"

if [[ ! -f "${SCANNER_DIR}/Dockerfile" ]]; then
  echo "ERROR: Missing ${SCANNER_DIR}/Dockerfile. Run from the CloudGuard repository." >&2
  exit 1
fi

echo "Authenticated gcloud account: ${ACTIVE_ACCOUNT}"
echo "Target GCP project: ${PROJECT_ID}"
echo "Target Cloud Run region: ${CLOUD_RUN_REGION}"

REQUIRED_APIS=(
  "run.googleapis.com"
  "cloudbuild.googleapis.com"
  "artifactregistry.googleapis.com"
  "secretmanager.googleapis.com"
)

ENABLED_APIS="$(gcloud services list --enabled --project="${PROJECT_ID}" --format='value(config.name)' || true)"
MISSING_APIS=()
for api in "${REQUIRED_APIS[@]}"; do
  if ! grep -Fxq "${api}" <<< "${ENABLED_APIS}"; then
    MISSING_APIS+=("${api}")
  fi
done

if [[ ${#MISSING_APIS[@]} -gt 0 ]]; then
  echo "Enabling required Google Cloud APIs: ${MISSING_APIS[*]}..."
  gcloud services enable "${MISSING_APIS[@]}" --project="${PROJECT_ID}"
else
  echo "Required Google Cloud APIs are already enabled."
fi

if ! gcloud secrets describe "${SECRET_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  echo "Creating Secret Manager secret '${SECRET_NAME}'..."
  gcloud secrets create "${SECRET_NAME}" \
    --replication-policy="automatic" \
    --project="${PROJECT_ID}" >/dev/null
else
  echo "Reusing existing Secret Manager secret '${SECRET_NAME}'."
fi

EXISTING_VERSION="$(gcloud secrets versions list "${SECRET_NAME}" \
  --project="${PROJECT_ID}" \
  --filter='state=ENABLED' \
  --limit=1 \
  --format='value(name)' || true)"

if [[ -n "${EXISTING_VERSION}" ]]; then
  echo "Preserving existing enabled token version (${EXISTING_VERSION}) in '${SECRET_NAME}'."
else
  echo "Generating cryptographically secure 256-bit token for '${SECRET_NAME}'..."
  if command -v openssl >/dev/null 2>&1; then
    GENERATED_TOKEN="$(openssl rand -hex 32)"
  elif command -v python3 >/dev/null 2>&1; then
    GENERATED_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32), end="")')"
  elif command -v node >/dev/null 2>&1; then
    GENERATED_TOKEN="$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')"
  else
    echo "ERROR: Could not find openssl, python3, or node to generate a secure random token." >&2
    exit 1
  fi

  printf '%s' "${GENERATED_TOKEN}" | gcloud secrets versions add "${SECRET_NAME}" \
    --project="${PROJECT_ID}" \
    --data-file=- >/dev/null
  unset GENERATED_TOKEN
  echo "Stored generated token in Secret Manager '${SECRET_NAME}' (token value never printed)."
fi

PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
SCANNER_SA="$(gcloud run services describe "${SCANNER_SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${CLOUD_RUN_REGION}" \
  --format='value(spec.template.spec.serviceAccountName)' 2>/dev/null || true)"

if [[ -z "${SCANNER_SA}" ]]; then
  SCANNER_SA="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
fi

echo "Granting Secret Manager accessor role on '${SECRET_NAME}' to ${SCANNER_SA}..."
gcloud secrets add-iam-policy-binding "${SECRET_NAME}" \
  --project="${PROJECT_ID}" \
  --member="serviceAccount:${SCANNER_SA}" \
  --role="roles/secretmanager.secretAccessor" \
  --quiet >/dev/null

echo "Deploying '${SCANNER_SERVICE_NAME}' from '${SCANNER_DIR}' to Cloud Run (${CLOUD_RUN_REGION})..."
gcloud run deploy "${SCANNER_SERVICE_NAME}" \
  --source "${SCANNER_DIR}" \
  --project "${PROJECT_ID}" \
  --region "${CLOUD_RUN_REGION}" \
  --platform managed \
  --port 8000 \
  --memory 2Gi \
  --cpu 1 \
  --timeout 120 \
  --allow-unauthenticated \
  --set-env-vars "NODE_ENV=production,SCAN_TIMEOUT_SECONDS=45" \
  --set-secrets "SCANNER_API_TOKEN=${SECRET_NAME}:latest"

DEPLOYED_URL="$(gcloud run services describe "${SCANNER_SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${CLOUD_RUN_REGION}" \
  --format='value(status.url)')"

if [[ -z "${DEPLOYED_URL}" ]]; then
  echo "ERROR: Deployment completed, but Cloud Run service URL could not be retrieved." >&2
  exit 1
fi

if command -v curl >/dev/null 2>&1; then
  HEALTH_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${DEPLOYED_URL}/health" || true)"
  UNAUTH_SCAN_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${DEPLOYED_URL}/scan" \
    -H 'Content-Type: application/json' \
    -d '{"project_name":"auth-verify","provider":"aws","format":"terraform","files":[{"path":"main.tf","content":"resource \"aws_s3_bucket\" \"b\" {}"}]}' || true)"
  echo "Verification: GET /health -> HTTP ${HEALTH_CODE}, unauthenticated POST /scan -> HTTP ${UNAUTH_SCAN_CODE}"
  if [[ "${UNAUTH_SCAN_CODE}" != "401" ]]; then
    echo "WARNING: Expected unauthenticated POST /scan to return HTTP 401, got HTTP ${UNAUTH_SCAN_CODE}." >&2
  fi
fi

echo ""
echo "================================================================"
echo "CloudGuard Checkov Scanner deployed to Cloud Run!"
echo "Scanner URL: ${DEPLOYED_URL}"
echo "================================================================"
echo "Next steps:"
echo "1. Open Google AI Studio > Settings > Secrets and set:"
echo "     SCANNER_API_URL=${DEPLOYED_URL}"
echo "     SCANNER_TIMEOUT_MS=45000"
echo "     SCANNER_API_TOKEN=<value from Secret Manager '${SECRET_NAME}'>"
echo ""
echo "2. If you also need to copy the token into AI Studio Secrets, inspect it locally with:"
echo "     gcloud secrets versions access latest --secret=${SECRET_NAME} --project=${PROJECT_ID}"
