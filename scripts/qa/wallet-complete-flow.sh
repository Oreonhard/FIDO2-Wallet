#!/usr/bin/env bash
set -euo pipefail

CASE=""
PORT=""
EVIDENCE=""
FORBIDDEN_SECRETS=()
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
PENDING=0
INTERRUPTED=0
LAST_STATUS=""
LAST_TOKEN=""
WALLET_ID=""
CREDENTIAL_ID=""
AUTH_STATE=""
QA_FLOW_RESOURCE_PREFIX="todo8-wallet-complete"

source "${HELPER_DIR}/wallet-complete-args.sh"
source "${HELPER_DIR}/wallet-registration-evidence.sh"
source "${HELPER_DIR}/wallet-registration-http.sh"
source "${HELPER_DIR}/wallet-registration-database.sh"
source "${HELPER_DIR}/wallet-registration-payloads.sh"
source "${HELPER_DIR}/wallet-complete-database.sh"
source "${HELPER_DIR}/wallet-registration-lifecycle.sh"

init_evidence() {
  mkdir -p "$(dirname "$EVIDENCE")"
  : > "$EVIDENCE"
  evidence_line "# Todo8 wallet complete QA"
  evidence_line "case=$CASE"
  evidence_line "port=$PORT"
  evidence_line "started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ "${#FORBIDDEN_SECRETS[@]}" -gt 0 ]; then
    evidence_line "forbidden_secrets=${FORBIDDEN_SECRETS[*]}"
  fi
}

record_request_body() {
  local label="$1"
  local file="$2"
  evidence_line "http_${label}_request_redacted<<JSON"
  redact_json_file "$file" >> "$EVIDENCE"
  evidence_line "JSON"
}

mark_pending_endpoint() {
  local label="$1"
  local status="$2"
  PENDING=1
  FAILED=1
  evidence_line "PENDING_ENDPOINT ${label} status=${status}"
}

issue_session() {
  local body="${TMP_DIR}/session.json"
  write_json '{"userId":"user_todo8","ttlSeconds":600}' "$body"
  record_request_body "dev_session" "$body"
  http_post "dev_session" "/v1/dev/sessions" "" "$body"
  require_setup_status "dev_session" "$LAST_STATUS" "201" >/dev/null || return 1
  LAST_TOKEN="$(json_value "${TMP_DIR}/dev_session.response.json" "token" 2>/dev/null || json_value "${TMP_DIR}/dev_session.response.json" "accessToken")"
}

prepare_registration() {
  local init_body registration_body registration_status init_response
  seed_user "user_todo8"
  issue_session || return 1
  init_body="${TMP_DIR}/wallet-init.json"
  write_init_request "$init_body" "iPhone 16 Pro"
  record_request_body "wallet_init" "$init_body"
  http_post "wallet_init" "/v1/wallets/init" "$LAST_TOKEN" "$init_body"
  assert_status "wallet_init" "$LAST_STATUS" "200" || return 1
  init_response="${TMP_DIR}/wallet_init.response.json"
  assert_init_body "$init_response" "user_todo8" || return 1
  WALLET_ID="$(json_value "$init_response" "walletId")"
  AUTH_STATE="${TMP_DIR}/authenticator-state.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" create-state "$AUTH_STATE"
  registration_body="${TMP_DIR}/registration-verify.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" registration "$AUTH_STATE" "$init_response" "$registration_body"
  record_request_body "registration_verify" "$registration_body"
  http_post "registration_verify" "/v1/webauthn/registration/verify" "$LAST_TOKEN" "$registration_body"
  registration_status="$LAST_STATUS"
  require_setup_status "registration_verify" "$registration_status" "200" >/dev/null || return 1
  CREDENTIAL_ID="$(json_value "${TMP_DIR}/registration_verify.response.json" "credentialId")"
  assert_no_forbidden_columns || return 1
  record_wallet_db_state "$WALLET_ID"
}

run_happy() {
  local options_body options_status verify_body complete_body challenge prf_input complete_status
  prepare_registration || return 1
  options_body="${TMP_DIR}/prf-self-test-options.json"
  write_json '{}' "$options_body"
  record_request_body "prf_self_test_options" "$options_body"
  http_post "prf_self_test_options" "/v1/wallets/${WALLET_ID}/prf-self-test/options" "$LAST_TOKEN" "$options_body"
  options_status="$LAST_STATUS"
  if [ "$options_status" = "404" ]; then mark_pending_endpoint "prf_self_test_options" "$options_status"; return 1; fi
  assert_status "prf_self_test_options" "$options_status" "200" || return 1
  challenge="$(json_value "${TMP_DIR}/prf_self_test_options.response.json" "challenge")"
  prf_input="$(json_value "${TMP_DIR}/prf_self_test_options.response.json" "prfInputsByCredential.${CREDENTIAL_ID}.first")"
  verify_body="${TMP_DIR}/prf-self-test-verify.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" assertion "$AUTH_STATE" "$challenge" "$CREDENTIAL_ID" "$verify_body"
  record_request_body "prf_self_test_verify" "$verify_body"
  http_post "prf_self_test_verify" "/v1/wallets/${WALLET_ID}/prf-self-test/verify" "$LAST_TOKEN" "$verify_body"
  [ "$LAST_STATUS" = "404" ] && { mark_pending_endpoint "prf_self_test_verify" "$LAST_STATUS"; return 1; }
  assert_status "prf_self_test_verify" "$LAST_STATUS" "200" || return 1
  complete_body="${TMP_DIR}/wallet-complete.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" complete "$WALLET_ID" "$CREDENTIAL_ID" "$complete_body" "" "$prf_input"
  record_request_body "wallet_complete" "$complete_body"
  http_post "wallet_complete" "/v1/wallets/${WALLET_ID}/complete" "$LAST_TOKEN" "$complete_body"
  complete_status="$LAST_STATUS"
  [ "$complete_status" = "404" ] && { mark_pending_endpoint "wallet_complete" "$complete_status"; return 1; }
  assert_status "wallet_complete" "$complete_status" "200" || return 1
  assert_wallet_active "$WALLET_ID" || return 1
  assert_encrypted_wallet_blob_stored "$WALLET_ID" || return 1
  assert_active_key_wrapping_count "$WALLET_ID" "1" || return 1
  assert_key_wrapping_material_stored "$WALLET_ID" || return 1
  assert_no_forbidden_columns || return 1
  record_wallet_db_state "$WALLET_ID"
}

run_forbidden_secret() {
  local forbidden body label status
  prepare_registration || return 1
  for forbidden in "${FORBIDDEN_SECRETS[@]+"${FORBIDDEN_SECRETS[@]}"}"; do
    label="forbidden_${forbidden}"
    body="${TMP_DIR}/${label}.json"
    node "${HELPER_DIR}/wallet-complete-payloads.mjs" complete "$WALLET_ID" "$CREDENTIAL_ID" "$body" "$forbidden"
    record_request_body "$label" "$body"
    http_post "$label" "/v1/wallets/${WALLET_ID}/complete" "$LAST_TOKEN" "$body"
    status="$LAST_STATUS"
    [ "$status" = "404" ] && { mark_pending_endpoint "$label" "$status"; return 1; }
    assert_status "$label" "$status" "400" || return 1
  done
  assert_wallet_initializing "$WALLET_ID" || return 1
  assert_encrypted_wallet_blob_absent "$WALLET_ID" || return 1
  assert_active_key_wrapping_count "$WALLET_ID" "0" || return 1
  assert_forbidden_secret_not_stored "$WALLET_ID" || return 1
  assert_no_forbidden_columns || return 1
  record_wallet_db_state "$WALLET_ID"
}

finalize_result() {
  if [ "$PENDING" -ne 0 ]; then
    evidence_line "RESULT=PENDING_ENDPOINT"
    return 1
  fi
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
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wallet-complete-flow.XXXXXX")"
  evidence_line "temp_dir=$TMP_DIR"
  start_postgres
  migrate_database
  start_server
  case "$CASE" in
    happy) run_happy || true ;;
    forbidden-secret) run_forbidden_secret || true ;;
  esac
  finalize_result
}

main "$@"
