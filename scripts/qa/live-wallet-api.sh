#!/usr/bin/env bash
set -euo pipefail

CASE=""
PORT=""
EVIDENCE=""
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HELPER_DIR="${ROOT}/scripts/qa/lib"
TMP_DIR=""
RUNTIME=""
CONTAINER_NAME=""
VOLUME_NAME=""
DB_PORT=""
SERVER_PID=""
HTTP_TOTAL=0
HTTP_200=0
HTTP_201=0
HTTP_400=0
HTTP_403=0
HTTP_404=0
HTTP_409=0
ASSERTIONS=0
FAILED=0
INTERRUPTED=0
LAST_STATUS=""
LAST_TOKEN=""
WALLET_ID=""
CREDENTIAL_ID=""
AUTH_STATE=""
QA_FLOW_RESOURCE_PREFIX="todo11-live-wallet"

fail() {
  printf 'ERROR %s\n' "$1" >&2
  FAILED=1
  if declare -F evidence_line >/dev/null 2>&1; then
    evidence_line "FAIL $1"
    evidence_line "RESULT=REJECTED"
  fi
  return 1
}

source "${HELPER_DIR}/wallet-registration-evidence.sh"
source "${HELPER_DIR}/wallet-registration-http.sh"
source "${HELPER_DIR}/wallet-registration-database.sh"
source "${HELPER_DIR}/wallet-registration-payloads.sh"
source "${HELPER_DIR}/wallet-complete-database.sh"
source "${HELPER_DIR}/wallet-registration-lifecycle.sh"
source "${HELPER_DIR}/live-wallet-server.sh"
source "${HELPER_DIR}/live-wallet-flow.sh"
source "${HELPER_DIR}/live-wallet-lifecycle-payloads.sh"
source "${HELPER_DIR}/live-wallet-lifecycle-recovery.sh"
source "${HELPER_DIR}/live-wallet-lifecycle-pairing.sh"
source "${HELPER_DIR}/live-wallet-lifecycle-rotation.sh"
source "${HELPER_DIR}/live-wallet-lifecycle-adversarial.sh"
source "${HELPER_DIR}/live-wallet-lifecycle-revoked.sh"
source "${HELPER_DIR}/live-wallet-lifecycle.sh"

usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/live-wallet-api.sh --case full-happy|revoked-credential|create-unlock|unlock-options-no-blob|lifecycle-happy|lifecycle-adversarial --port PORT --evidence PATH
USAGE
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --case) CASE="${2:-}"; shift 2 ;;
      --port) PORT="${2:-}"; shift 2 ;;
      --evidence) EVIDENCE="${2:-}"; shift 2 ;;
      --help) usage; exit 0 ;;
      *) printf 'ERROR unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
  done
}

valid_port() {
  [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

validate_args() {
  case "$CASE" in
    full-happy|revoked-credential|create-unlock|unlock-options-no-blob|lifecycle-happy|lifecycle-adversarial) ;;
    *) printf 'ERROR invalid --case\n' >&2; usage >&2; exit 2 ;;
  esac
  valid_port "$PORT" || { printf 'ERROR invalid --port\n' >&2; usage >&2; exit 2; }
  [ -n "$EVIDENCE" ] || { printf 'ERROR missing --evidence\n' >&2; usage >&2; exit 2; }
}

init_live_evidence() {
  mkdir -p "$(dirname "$EVIDENCE")"
  : > "$EVIDENCE"
  evidence_line "# Todo19 live wallet API manual-surface QA"
  evidence_line "case=$CASE"
  evidence_line "port=$PORT"
  evidence_line "started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  evidence_line "command=./scripts/qa/live-wallet-api.sh --case $CASE --port $PORT --evidence $EVIDENCE"
  evidence_line "crypto_scope=opaque_lifecycle_storage_transition_only_not_client_crypto_validity"
  evidence_line "transport_observable=curl_i_http_status_header_body_transcript"
  record_producer_provenance
}

source_sha256() {
  node --input-type=module - "$ROOT/$1" <<'NODE'
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
process.stdout.write(createHash("sha256").update(readFileSync(process.argv[2], "utf8")).digest("hex"))
NODE
}

record_producer_source() {
  local source_path="$1"
  evidence_line "producer_source_sha256 path=$source_path sha256=$(source_sha256 "$source_path")"
}

record_producer_provenance() {
  evidence_line "trusted_producer=task19-live-wallet-api.v1"
  record_producer_source "scripts/qa/live-wallet-api.sh"
  record_producer_source "scripts/qa/lib/live-wallet-lifecycle.sh"
  record_producer_source "scripts/qa/lib/live-wallet-flow.sh"
  record_producer_source "scripts/qa/lib/wallet-registration-database.sh"
}

finalize_result() {
  if [ "$ASSERTIONS" -eq 0 ]; then
    evidence_line "ASSERTION_COUNT_ZERO"
    FAILED=1
  fi
  if [ "$FAILED" -ne 0 ]; then
    evidence_line "RESULT=REJECTED"
    return 1
  fi
  evidence_line "RESULT=PASS"
  evidence_line "APPROVED case=$CASE"
  printf 'APPROVED case=%s evidence=%s\n' "$CASE" "$EVIDENCE"
}

main() {
  parse_args "$@"
  validate_args
  init_live_evidence
  trap cleanup EXIT
  trap on_signal INT TERM
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/live-wallet-api.XXXXXX")"
  evidence_line "temp_dir=$TMP_DIR"
  start_postgres
  migrate_database
  start_live_server
  case "$CASE" in
    full-happy) run_lifecycle_happy || true ;;
    revoked-credential) run_revoked_credential_surface || true ;;
    create-unlock) run_create_unlock || true ;;
    unlock-options-no-blob) run_options_no_blob || true ;;
    lifecycle-happy) run_lifecycle_happy || true ;;
    lifecycle-adversarial) run_lifecycle_adversarial || true ;;
  esac
  finalize_result
}

main "$@"
