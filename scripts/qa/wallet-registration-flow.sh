#!/usr/bin/env bash
set -euo pipefail

CASE=""
PORT=""
USER_ID=""
DEVICE=""
USER_A=""
USER_B=""
FORBIDDEN_FIXTURE=""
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

source "${HELPER_DIR}/wallet-registration-args.sh"
source "${HELPER_DIR}/wallet-registration-evidence.sh"
source "${HELPER_DIR}/wallet-registration-http.sh"
source "${HELPER_DIR}/wallet-registration-database.sh"
source "${HELPER_DIR}/wallet-registration-payloads.sh"
source "${HELPER_DIR}/wallet-registration-lifecycle.sh"

issue_session() {
  local user="$1"
  local body="${TMP_DIR}/session-${user}.json"
  local response="${TMP_DIR}/session-${user}.response.json"
  write_json "{\"userId\":\"${user}\",\"ttlSeconds\":600}" "$body"
  local status
  http_post "dev_session_${user}" "/v1/dev/sessions" "" "$body"
  status="$LAST_STATUS"
  require_setup_status "dev_session_${user}" "$status" "201" >/dev/null || return 1
  cp "${TMP_DIR}/dev_session_${user}.response.json" "$response"
  LAST_TOKEN="$(json_value "$response" "token" 2>/dev/null || json_value "$response" "accessToken")"
}

run_init_happy() {
  local effective_user token init_body init_status init_response wallet_id
  effective_user="$(protocol_user_id "$USER_ID")"
  evidence_line "requested_user=$USER_ID effective_user=$effective_user"
  seed_user "$effective_user"
  issue_session "$effective_user" || return 1
  token="$LAST_TOKEN"
  init_body="${TMP_DIR}/wallet-init.json"
  write_init_request "$init_body" "$DEVICE"
  http_post "wallet_init" "/v1/wallets/init" "$token" "$init_body"
  init_status="$LAST_STATUS"
  if assert_status "wallet_init" "$init_status" "200"; then
    init_response="${TMP_DIR}/wallet_init.response.json"
    assert_init_body "$init_response" "$effective_user" || return 1
    wallet_id="$(json_value "$init_response" "walletId")"
    assert_wallet_initializing "$wallet_id" || return 1
    assert_no_forbidden_columns || return 1
  fi
}

run_forbidden_prf_cross_user() {
  local effective_a effective_b token_a token_b init_body init_status init_response wallet_id forbidden_body forbidden_status cross_body cross_status
  effective_a="$(protocol_user_id "$USER_A")"
  effective_b="$(protocol_user_id "$USER_B")"
  evidence_line "requested_user_a=$USER_A effective_user_a=$effective_a"
  evidence_line "requested_user_b=$USER_B effective_user_b=$effective_b"
  seed_user "$effective_a"
  seed_user "$effective_b"
  issue_session "$effective_a" || return 1
  token_a="$LAST_TOKEN"
  issue_session "$effective_b" || return 1
  token_b="$LAST_TOKEN"
  init_body="${TMP_DIR}/wallet-init-a.json"
  write_init_request "$init_body" "iPhone 16 Pro"
  http_post "wallet_init_a" "/v1/wallets/init" "$token_a" "$init_body"
  init_status="$LAST_STATUS"
  if ! assert_status "wallet_init_a" "$init_status" "200"; then
    return 1
  fi
  init_response="${TMP_DIR}/wallet_init_a.response.json"
  assert_init_body "$init_response" "$effective_a" || return 1
  wallet_id="$(json_value "$init_response" "walletId")"
  forbidden_body="${TMP_DIR}/forbidden-registration.json"
  WALLET_ID="$wallet_id" node --input-type=module - "$FORBIDDEN_FIXTURE" "$forbidden_body" <<'NODE'
import { readFileSync, writeFileSync } from "node:fs"
const data = JSON.parse(readFileSync(process.argv[2], "utf8"))
data.walletId = process.env.WALLET_ID
writeFileSync(process.argv[3], `${JSON.stringify(data)}\n`)
NODE
  http_post "forbidden_registration" "/v1/webauthn/registration/verify" "$token_a" "$forbidden_body"
  forbidden_status="$LAST_STATUS"
  assert_status "forbidden_registration" "$forbidden_status" "400" || return 1
  cross_body="${TMP_DIR}/cross-user-registration.json"
  write_cross_user_request "$FORBIDDEN_FIXTURE" "$cross_body" "$wallet_id"
  http_post "cross_user_registration" "/v1/webauthn/registration/verify" "$token_b" "$cross_body"
  cross_status="$LAST_STATUS"
  assert_status_one_of "cross_user_registration" "$cross_status" "403" "404" || return 1
  assert_wallet_initializing "$wallet_id" || return 1
  assert_no_forbidden_columns || return 1
}

finalize_result() {
  if [ "$ASSERTIONS" -eq 0 ]; then
    evidence_line "ASSERTION_COUNT_ZERO"
    fail "ASSERTION_COUNT_ZERO"
    return 1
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
  init_evidence
  trap cleanup EXIT
  trap on_signal INT TERM
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wallet-registration-flow.XXXXXX")"
  evidence_line "temp_dir=$TMP_DIR"
  start_postgres
  migrate_database
  start_server
  if [ -n "${QA_WALLET_REGISTRATION_PAUSE_AFTER_RESOURCES:-}" ]; then
    evidence_line "pause_after_resources_seconds=$QA_WALLET_REGISTRATION_PAUSE_AFTER_RESOURCES"
    sleep "$QA_WALLET_REGISTRATION_PAUSE_AFTER_RESOURCES"
  fi
  case "$CASE" in
    init-happy) run_init_happy ;;
    forbidden-prf-cross-user) run_forbidden_prf_cross_user ;;
  esac
  finalize_result
}

main "$@"
