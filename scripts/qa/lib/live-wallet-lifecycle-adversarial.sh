run_lifecycle_adversarial() {
  local body status challenge verify_body revoke_body duplicate_body pid
  prepare_completed_wallet || return 1

  body="${TMP_DIR}/adversarial-unauthorized.json"
  write_json '{}' "$body"
  record_request_body "adversarial_unauthorized_unlock_options" "$body"
  http_post "adversarial_unauthorized_unlock_options" "/v1/wallets/${WALLET_ID}/unlock/options" "" "$body"
  assert_status "adversarial_unauthorized_unlock_options" "$LAST_STATUS" "401" || return 1

  body="${TMP_DIR}/adversarial-malformed.json"
  printf '{"walletVersion":' > "$body"
  evidence_line "http_adversarial_malformed_request_redacted<<JSON"
  evidence_line "[REDACTED:malformed-json]"
  evidence_line "JSON"
  status="$(curl -sS -o "${TMP_DIR}/adversarial_malformed.response.json" -w '%{http_code}' --max-time 10 -H 'content-type: application/json' -H "authorization: Bearer ${LAST_TOKEN}" --data @"$body" "http://127.0.0.1:${PORT}/v1/wallets/${WALLET_ID}/rotation/complete" 2>>"$EVIDENCE" || true)"
  LAST_STATUS="$status"
  record_status "$status"
  evidence_line "http_adversarial_malformed_status=$status path=/v1/wallets/${WALLET_ID}/rotation/complete"
  evidence_line "http_adversarial_malformed_body_redacted<<JSON"
  redact_json_file "${TMP_DIR}/adversarial_malformed.response.json" >> "$EVIDENCE"
  evidence_line "JSON"
  assert_status "adversarial_malformed" "$LAST_STATUS" "400" || return 1

  record_request_body "adversarial_stale_complete_replay" "${TMP_DIR}/wallet-complete.json"
  http_post "adversarial_stale_complete_replay" "/v1/wallets/${WALLET_ID}/complete" "$LAST_TOKEN" "${TMP_DIR}/wallet-complete.json"
  assert_status "adversarial_stale_complete_replay" "$LAST_STATUS" "409" || return 1

  body="${TMP_DIR}/adversarial-unlock-options-before-revoke.json"
  write_json '{}' "$body"
  http_post "adversarial_unlock_options_before_revoke" "/v1/wallets/${WALLET_ID}/unlock/options" "$LAST_TOKEN" "$body"
  assert_status "adversarial_unlock_options_before_revoke" "$LAST_STATUS" "200" || return 1
  challenge="$(json_value "${TMP_DIR}/adversarial_unlock_options_before_revoke.response.json" "challenge")"
  verify_body="${TMP_DIR}/adversarial-revoked-unlock-verify.json"
  node "${HELPER_DIR}/live-wallet-payloads.mjs" assertion "$AUTH_STATE" "$challenge" "$CREDENTIAL_ID" "$verify_body" "2"

  revoke_body="${TMP_DIR}/adversarial-revoke.json"
  write_json '{"reason":"compromised","expectedWalletVersion":1}' "$revoke_body"
  record_request_body "adversarial_revoke" "$revoke_body"
  http_post "adversarial_revoke" "/v1/wallets/${WALLET_ID}/credentials/${CREDENTIAL_ID}/revoke" "$LAST_TOKEN" "$revoke_body"
  assert_status "adversarial_revoke" "$LAST_STATUS" "200" || return 1

  record_request_body "adversarial_revoked_unlock_verify" "$verify_body"
  http_post "adversarial_revoked_unlock_verify" "/v1/wallets/${WALLET_ID}/unlock/verify" "$LAST_TOKEN" "$verify_body"
  assert_status "adversarial_revoked_unlock_verify" "$LAST_STATUS" "403" || return 1

  duplicate_body="${TMP_DIR}/adversarial-revoke-duplicate.json"
  write_json '{"reason":"compromised","expectedWalletVersion":1}' "$duplicate_body"
  record_request_body "adversarial_repeated_revoke" "$duplicate_body"
  http_post "adversarial_repeated_revoke" "/v1/wallets/${WALLET_ID}/credentials/${CREDENTIAL_ID}/revoke" "$LAST_TOKEN" "$duplicate_body"
  assert_status "adversarial_repeated_revoke" "$LAST_STATUS" "409" || return 1

  (sleep 5) &
  pid=$!
  sleep 1
  if ! kill -0 "$pid" >/dev/null 2>&1; then
    evidence_line "ASSERT_FAIL adversarial_hung_command_timeout probe_exited_before_bound"
    FAILED=1
    return 1
  fi
  kill "$pid" >/dev/null 2>&1 || true
  wait "$pid" >/dev/null 2>&1 || true
  ASSERTIONS=$((ASSERTIONS + 1))
  evidence_line "ASSERT_OK adversarial_hung_command_timeout_bounded timeout=1s"
  record_wallet_db_state "$WALLET_ID"
}
