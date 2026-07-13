run_recovery_lifecycle() {
  local recovery_body recovery_options_body recovery_state recovery_registration recovery_complete_body
  local recovered_credential_id quoted_wallet
  recovery_body="${TMP_DIR}/recovery-wrapping.json"
  lifecycle_payload recovery-wrapping "$WALLET_ID" "$recovery_body"
  assert_lifecycle_material "recovery_wrapping" "$recovery_body" || return 1
  record_request_body "recovery_wrapping" "$recovery_body"
  http_post "recovery_wrapping" "/v1/wallets/${WALLET_ID}/recovery/wrappings" "$LAST_TOKEN" "$recovery_body"
  assert_status "recovery_wrapping" "$LAST_STATUS" "200" || return 1
  quoted_wallet="$(sql_literal "$WALLET_ID")"
  assert_db_scalar "db_active_recovery_wrapping_count" "select count(*) from wallet_recovery_wrappings where wallet_id=${quoted_wallet} and active=true;" "1" || return 1

  recovery_options_body="${TMP_DIR}/recovery-options.json"
  write_json '{}' "$recovery_options_body"
  record_request_body "recovery_options" "$recovery_options_body"
  http_post "recovery_options" "/v1/wallets/${WALLET_ID}/recovery/options" "$LAST_TOKEN" "$recovery_options_body"
  assert_status "recovery_options" "$LAST_STATUS" "200" || return 1

  recovery_state="${TMP_DIR}/recovery-authenticator-state.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" create-state "$recovery_state"
  recovery_registration="${TMP_DIR}/recovery-registration-verify.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" registration "$recovery_state" "${TMP_DIR}/recovery_options.response.json" "$recovery_registration"
  record_request_body "recovery_registration_local_fixture" "$recovery_registration"
  recovered_credential_id="$(node --input-type=module - "$recovery_registration" <<'NODE'
import { readFileSync } from "node:fs"
const registration = JSON.parse(readFileSync(process.argv[2], "utf8"))
process.stdout.write(`cred_recovery_${registration.registrationResponse.rawId.replaceAll("-", "_")}`)
NODE
)"
  recovery_complete_body="${TMP_DIR}/recovery-complete.json"
  lifecycle_payload recovery-complete "$recovery_registration" "$WALLET_ID" "$recovered_credential_id" "$recovery_complete_body"
  assert_lifecycle_material "recovery_complete" "$recovery_complete_body" || return 1
  record_request_body "recovery_complete" "$recovery_complete_body"
  http_post "recovery_complete" "/v1/wallets/${WALLET_ID}/recovery/complete" "$LAST_TOKEN" "$recovery_complete_body"
  assert_status "recovery_complete" "$LAST_STATUS" "200" || return 1
  assert_db_scalar "db_active_key_wrapping_count_after_recovery" "select count(*) from wallet_key_wrappings where wallet_id=${quoted_wallet} and active=true;" "2" || return 1
  RECOVERED_CREDENTIAL_ID="$recovered_credential_id"
}
