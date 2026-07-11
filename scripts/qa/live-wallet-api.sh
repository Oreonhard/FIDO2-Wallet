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

usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/live-wallet-api.sh --case create-unlock|unlock-options-no-blob --port PORT --evidence PATH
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
    create-unlock|unlock-options-no-blob) ;;
    *) printf 'ERROR invalid --case\n' >&2; usage >&2; exit 2 ;;
  esac
  valid_port "$PORT" || { printf 'ERROR invalid --port\n' >&2; usage >&2; exit 2; }
  [ -n "$EVIDENCE" ] || { printf 'ERROR missing --evidence\n' >&2; usage >&2; exit 2; }
}

init_live_evidence() {
  mkdir -p "$(dirname "$EVIDENCE")"
  : > "$EVIDENCE"
  evidence_line "# Todo11 live wallet API QA"
  evidence_line "case=$CASE"
  evidence_line "port=$PORT"
  evidence_line "started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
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
  evidence_line "RESULT=APPROVED"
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
    create-unlock) run_create_unlock || true ;;
    unlock-options-no-blob) run_options_no_blob || true ;;
  esac
  finalize_result
}

main "$@"
