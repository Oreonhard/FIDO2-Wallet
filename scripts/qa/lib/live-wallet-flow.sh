record_request_body() {
  local label="$1"
  local file="$2"
  if [ -f "${HELPER_DIR}/live-wallet-lifecycle-payloads.mjs" ]; then
    (cd "$ROOT" && pnpm exec -- node --experimental-strip-types "${HELPER_DIR}/live-wallet-lifecycle-payloads.mjs" metadata "$label" "$file" >> "$EVIDENCE")
  fi
  evidence_line "http_${label}_request_redacted<<JSON"
  redact_json_file "$file" >> "$EVIDENCE"
  evidence_line "JSON"
}

issue_session() {
  local body="${TMP_DIR}/session.json"
  write_json '{"userId":"user_todo8","ttlSeconds":600}' "$body"
  record_request_body "dev_session" "$body"
  http_post "dev_session" "/v1/dev/sessions" "" "$body"
  require_setup_status "dev_session" "$LAST_STATUS" "201" >/dev/null || return 1
  LAST_TOKEN="$(json_value "${TMP_DIR}/dev_session.response.json" "token")"
}

prepare_completed_wallet() {
  local init_body registration_body options_body verify_body complete_body challenge prf_input
  seed_user "user_todo8"
  issue_session || return 1
  init_body="${TMP_DIR}/wallet-init.json"
  write_init_request "$init_body" "iPhone 16 Pro"
  record_request_body "wallet_init" "$init_body"
  http_post "wallet_init" "/v1/wallets/init" "$LAST_TOKEN" "$init_body"
  assert_status "wallet_init" "$LAST_STATUS" "200" || return 1
  assert_init_body "${TMP_DIR}/wallet_init.response.json" "user_todo8" || return 1
  WALLET_ID="$(json_value "${TMP_DIR}/wallet_init.response.json" "walletId")"
  AUTH_STATE="${TMP_DIR}/authenticator-state.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" create-state "$AUTH_STATE"
  registration_body="${TMP_DIR}/registration-verify.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" registration "$AUTH_STATE" "${TMP_DIR}/wallet_init.response.json" "$registration_body"
  record_request_body "registration_verify" "$registration_body"
  http_post "registration_verify" "/v1/webauthn/registration/verify" "$LAST_TOKEN" "$registration_body"
  require_setup_status "registration_verify" "$LAST_STATUS" "200" >/dev/null || return 1
  CREDENTIAL_ID="$(json_value "${TMP_DIR}/registration_verify.response.json" "credentialId")"
  options_body="${TMP_DIR}/prf-self-test-options.json"
  write_json '{}' "$options_body"
  http_post "prf_self_test_options" "/v1/wallets/${WALLET_ID}/prf-self-test/options" "$LAST_TOKEN" "$options_body"
  assert_status "prf_self_test_options" "$LAST_STATUS" "200" || return 1
  challenge="$(json_value "${TMP_DIR}/prf_self_test_options.response.json" "challenge")"
  prf_input="$(json_value "${TMP_DIR}/prf_self_test_options.response.json" "prfInputsByCredential.${CREDENTIAL_ID}.first")"
  verify_body="${TMP_DIR}/prf-self-test-verify.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" assertion "$AUTH_STATE" "$challenge" "$CREDENTIAL_ID" "$verify_body"
  http_post "prf_self_test_verify" "/v1/wallets/${WALLET_ID}/prf-self-test/verify" "$LAST_TOKEN" "$verify_body"
  assert_status "prf_self_test_verify" "$LAST_STATUS" "200" || return 1
  complete_body="${TMP_DIR}/wallet-complete.json"
  lifecycle_payload wallet-complete "$WALLET_ID" "$CREDENTIAL_ID" "$prf_input" "$complete_body"
  assert_lifecycle_material "wallet_complete" "$complete_body" || return 1
  record_request_body "wallet_complete" "$complete_body"
  http_post "wallet_complete" "/v1/wallets/${WALLET_ID}/complete" "$LAST_TOKEN" "$complete_body"
  assert_status "wallet_complete" "$LAST_STATUS" "200" || return 1
  assert_wallet_active "$WALLET_ID" || return 1
  assert_encrypted_wallet_blob_stored "$WALLET_ID" || return 1
  assert_key_wrapping_material_stored "$WALLET_ID" || return 1
}

assert_no_unlock_options_material() {
  local file="$1"
  if node --input-type=module - "$file" <<'NODE'
import { readFileSync } from "node:fs"
const forbidden = /encryptedWalletBlob|wrappedDEK|walletDEK|rawDEK|KEK|plaintext|prfOutput|secret/iu
const text = JSON.stringify(JSON.parse(readFileSync(process.argv[2], "utf8")))
if (forbidden.test(text)) process.exit(1)
NODE
  then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK unlock_options_no_blob_or_secret"
    return 0
  fi
  evidence_line "ASSERT_FAIL unlock_options_material_leak"
  FAILED=1
  return 1
}

run_unlock_options() {
  local body="${TMP_DIR}/unlock-options.json"
  write_json '{}' "$body"
  record_request_body "unlock_options" "$body"
  http_post "unlock_options" "/v1/wallets/${WALLET_ID}/unlock/options" "$LAST_TOKEN" "$body"
  assert_status "unlock_options" "$LAST_STATUS" "200" || return 1
  assert_no_unlock_options_material "${TMP_DIR}/unlock_options.response.json" || return 1
}

assert_unlock_verify_material() {
  local file="$1"
  if node --input-type=module - "$file" <<'NODE'
import { readFileSync } from "node:fs"
const data = JSON.parse(readFileSync(process.argv[2], "utf8"))
if (data.verified !== true) process.exit(1)
if (typeof data.encryptedWalletBlob !== "string" || data.encryptedWalletBlob.length === 0) process.exit(1)
if (typeof data.keyWrapping?.wrappedDEK !== "string" || data.keyWrapping.wrappedDEK.length === 0) process.exit(1)
if (typeof data.keyWrapping?.credentialId !== "string") process.exit(1)
NODE
  then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK unlock_verify_selected_blob_and_wrapping_returned"
    return 0
  fi
  evidence_line "ASSERT_FAIL unlock_verify_material_shape"
  FAILED=1
  return 1
}

run_create_unlock() {
  local challenge verify_body
  prepare_completed_wallet || return 1
  run_unlock_options || return 1
  challenge="$(json_value "${TMP_DIR}/unlock_options.response.json" "challenge")"
  verify_body="${TMP_DIR}/unlock-verify.json"
  node "${HELPER_DIR}/live-wallet-payloads.mjs" assertion "$AUTH_STATE" "$challenge" "$CREDENTIAL_ID" "$verify_body" "2"
  record_request_body "unlock_verify" "$verify_body"
  http_post "unlock_verify" "/v1/wallets/${WALLET_ID}/unlock/verify" "$LAST_TOKEN" "$verify_body"
  assert_status "unlock_verify" "$LAST_STATUS" "200" || return 1
  assert_unlock_verify_material "${TMP_DIR}/unlock_verify.response.json" || return 1
  record_wallet_db_state "$WALLET_ID"
}

run_options_no_blob() {
  prepare_completed_wallet || return 1
  run_unlock_options || return 1
  record_wallet_db_state "$WALLET_ID"
}
