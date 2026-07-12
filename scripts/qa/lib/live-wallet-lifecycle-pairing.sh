run_pairing_lifecycle() {
  local options_body challenge assertion_body create_body session_id join_body approve_body transfer_body complete_body
  local target_init_body target_state target_registration_body target_credential_id
  target_init_body="${TMP_DIR}/pairing-target-wallet-init.json"
  write_init_request "$target_init_body" "Pairing Target MacBook"
  record_request_body "pairing_target_wallet_init" "$target_init_body"
  http_post "pairing_target_wallet_init" "/v1/wallets/init" "$LAST_TOKEN" "$target_init_body"
  assert_status "pairing_target_wallet_init" "$LAST_STATUS" "200" || return 1
  target_state="${TMP_DIR}/pairing-target-authenticator-state.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" create-state "$target_state"
  target_registration_body="${TMP_DIR}/pairing-target-registration-verify.json"
  node "${HELPER_DIR}/wallet-complete-payloads.mjs" registration "$target_state" "${TMP_DIR}/pairing_target_wallet_init.response.json" "$target_registration_body"
  record_request_body "pairing_target_registration_verify" "$target_registration_body"
  http_post "pairing_target_registration_verify" "/v1/webauthn/registration/verify" "$LAST_TOKEN" "$target_registration_body"
  assert_status "pairing_target_registration_verify" "$LAST_STATUS" "200" || return 1
  target_credential_id="$(json_value "${TMP_DIR}/pairing_target_registration_verify.response.json" "credentialId")"

  options_body="${TMP_DIR}/pairing-recent-assertion-options.json"
  write_json '{}' "$options_body"
  http_post "pairing_recent_assertion_options" "/v1/wallets/${WALLET_ID}/unlock/options" "$LAST_TOKEN" "$options_body"
  assert_status "pairing_recent_assertion_options" "$LAST_STATUS" "200" || return 1
  challenge="$(json_value "${TMP_DIR}/pairing_recent_assertion_options.response.json" "challenge")"
  assertion_body="${TMP_DIR}/pairing-recent-assertion.json"
  node "${HELPER_DIR}/live-wallet-payloads.mjs" assertion "$AUTH_STATE" "$challenge" "$CREDENTIAL_ID" "$assertion_body" "3"
  create_body="${TMP_DIR}/pairing-create.json"
  lifecycle_payload pairing-create "$assertion_body" "$WALLET_ID" "$create_body"
  assert_lifecycle_material "pairing_create" "$create_body" || return 1
  record_request_body "pairing_create" "$create_body"
  http_post "pairing_create" "/v1/wallets/${WALLET_ID}/pairing/sessions" "$LAST_TOKEN" "$create_body"
  assert_status "pairing_create" "$LAST_STATUS" "201" || return 1
  session_id="$(json_value "${TMP_DIR}/pairing_create.response.json" "sessionId")"

  join_body="${TMP_DIR}/pairing-join.json"
  lifecycle_payload pairing-join "$session_id" "$join_body"
  assert_lifecycle_material "pairing_join" "$join_body" || return 1
  record_request_body "pairing_join" "$join_body"
  http_post "pairing_join" "/v1/pairing/${session_id}/join" "$LAST_TOKEN" "$join_body"
  assert_status "pairing_join" "$LAST_STATUS" "200" || return 1

  approve_body="${TMP_DIR}/pairing-approve.json"
  node --input-type=module - "${TMP_DIR}/pairing_join.response.json" "$approve_body" <<'NODE'
import { readFileSync, writeFileSync } from "node:fs"
const joined = JSON.parse(readFileSync(process.argv[2], "utf8"))
writeFileSync(process.argv[3], `${JSON.stringify({
  sessionId: joined.preRegistrationTranscript.sessionId,
  preRegistrationTranscriptHash: joined.preRegistrationTranscriptHash,
  sasConfirmed: true,
})}\n`)
NODE
  record_request_body "pairing_approve" "$approve_body"
  http_post "pairing_approve" "/v1/pairing/${session_id}/approve" "$LAST_TOKEN" "$approve_body"
  assert_status "pairing_approve" "$LAST_STATUS" "200" || return 1

  transfer_body="${TMP_DIR}/pairing-dek-transfer.json"
  lifecycle_payload pairing-dek-transfer "${TMP_DIR}/pairing_join.response.json" "$target_credential_id" "$transfer_body"
  assert_lifecycle_material "pairing_dek_transfer" "$transfer_body" || return 1
  record_request_body "pairing_dek_transfer" "$transfer_body"
  http_post "pairing_dek_transfer" "/v1/pairing/${session_id}/dek-transfer" "$LAST_TOKEN" "$transfer_body"
  assert_status "pairing_dek_transfer" "$LAST_STATUS" "200" || return 1

  complete_body="${TMP_DIR}/pairing-complete.json"
  lifecycle_payload pairing-complete "$transfer_body" "$WALLET_ID" "$target_credential_id" "$complete_body"
  assert_lifecycle_material "pairing_complete" "$complete_body" || return 1
  record_request_body "pairing_complete" "$complete_body"
  http_post "pairing_complete" "/v1/pairing/${session_id}/complete" "$LAST_TOKEN" "$complete_body"
  assert_status "pairing_complete" "$LAST_STATUS" "200" || return 1
  assert_db_scalar "db_pairing_completed_count" "select count(*) from device_pairing_sessions where id=$(sql_literal "$session_id") and status='completed';" "1" || return 1
}
