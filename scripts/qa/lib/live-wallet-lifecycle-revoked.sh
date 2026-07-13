assert_revoked_excluded_from_unlock_options() {
  local file="$1"
  local revoked="$2"
  local active="$3"
  if node --input-type=module - "$file" "$revoked" "$active" <<'NODE'
import { readFileSync } from "node:fs"
const data = JSON.parse(readFileSync(process.argv[2], "utf8"))
const revoked = process.argv[3]
const active = process.argv[4]
const allowed = new Set((data.allowCredentials ?? []).map((credential) => credential.id))
if (allowed.has(revoked)) process.exit(1)
if (!allowed.has(active)) process.exit(1)
if (typeof data.prfInputsByCredential?.[active]?.first !== "string") process.exit(1)
NODE
  then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK revoked_credential_exclusion revoked=$revoked retained_active=$active"
    return 0
  fi
  evidence_line "ASSERT_FAIL revoked_credential_exclusion revoked=$revoked retained_active=$active"
  FAILED=1
  return 1
}

assert_revoked_verify_error_code() {
  local file="$1"
  local actual
  if actual="$(node --input-type=module - "$file" <<'NODE'
import { readFileSync } from "node:fs"
const data = JSON.parse(readFileSync(process.argv[2], "utf8"))
const code = data?.error?.code
if (typeof code !== "string") process.exit(1)
process.stdout.write(code)
NODE
  )" && [ "$actual" = "credential_revoked" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK revoked_credential_verify_error_code code=credential_revoked"
    return 0
  fi
  actual="$(printf '%s' "${actual:-missing_or_unparseable}" | LC_ALL=C tr -c 'A-Za-z0-9_.:-' '_')"
  evidence_line "ASSERT_FAIL revoked_credential_verify_error_code actual=$actual expected=credential_revoked"
  FAILED=1
  return 1
}

run_revoked_credential_surface() {
  local options_body challenge verify_body revoke_body post_options_body
  RECOVERED_CREDENTIAL_ID=""
  prepare_completed_wallet || return 1
  run_recovery_lifecycle || return 1

  options_body="${TMP_DIR}/revoked-pre-options.json"
  write_json '{}' "$options_body"
  record_request_body "revoked_pre_unlock_options" "$options_body"
  http_post "revoked_pre_unlock_options" "/v1/wallets/${WALLET_ID}/unlock/options" "$LAST_TOKEN" "$options_body"
  assert_status "revoked_pre_unlock_options" "$LAST_STATUS" "200" || return 1
  challenge="$(json_value "${TMP_DIR}/revoked_pre_unlock_options.response.json" "challenge")"
  verify_body="${TMP_DIR}/revoked-unlock-verify.json"
  node "${HELPER_DIR}/live-wallet-payloads.mjs" assertion "$AUTH_STATE" "$challenge" "$CREDENTIAL_ID" "$verify_body" "2"

  revoke_body="${TMP_DIR}/revoked-credential-revoke.json"
  write_json '{"reason":"device_lost","expectedWalletVersion":1}' "$revoke_body"
  record_request_body "revoked_credential_revoke" "$revoke_body"
  http_post "revoked_credential_revoke" "/v1/wallets/${WALLET_ID}/credentials/${CREDENTIAL_ID}/revoke" "$LAST_TOKEN" "$revoke_body"
  assert_status "revoked_credential_revoke" "$LAST_STATUS" "200" || return 1

  post_options_body="${TMP_DIR}/revoked-post-options.json"
  write_json '{}' "$post_options_body"
  record_request_body "revoked_post_unlock_options" "$post_options_body"
  http_post "revoked_post_unlock_options" "/v1/wallets/${WALLET_ID}/unlock/options" "$LAST_TOKEN" "$post_options_body"
  assert_status "revoked_post_unlock_options" "$LAST_STATUS" "200" || return 1
  assert_revoked_excluded_from_unlock_options "${TMP_DIR}/revoked_post_unlock_options.response.json" "$CREDENTIAL_ID" "$RECOVERED_CREDENTIAL_ID" || return 1

  record_request_body "revoked_unlock_verify" "$verify_body"
  http_post "revoked_unlock_verify" "/v1/wallets/${WALLET_ID}/unlock/verify" "$LAST_TOKEN" "$verify_body"
  assert_status "revoked_unlock_verify" "$LAST_STATUS" "403" || return 1
  assert_revoked_verify_error_code "${TMP_DIR}/revoked_unlock_verify.response.json" || return 1
  evidence_line "ASSERT_OK revoked_credential_verify_403"
  record_wallet_db_state "$WALLET_ID"
}
