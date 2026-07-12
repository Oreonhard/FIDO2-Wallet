run_rotation_lifecycle() {
  local body complete_body quoted_wallet
  body="${TMP_DIR}/rotation-options.json"
  write_json '{}' "$body"
  record_request_body "rotation_options" "$body"
  http_post "rotation_options" "/v1/wallets/${WALLET_ID}/rotation/options" "$LAST_TOKEN" "$body"
  assert_status "rotation_options" "$LAST_STATUS" "200" || return 1
  complete_body="${TMP_DIR}/rotation-complete.json"
  lifecycle_payload rotation-complete "${TMP_DIR}/rotation_options.response.json" "$complete_body"
  ROTATED_CREDENTIAL_ID="$(json_value "$complete_body" "activeKeyWrappings.0.credentialId")"
  assert_lifecycle_material "rotation_complete" "$complete_body" || return 1
  record_request_body "rotation_complete" "$complete_body"
  http_post "rotation_complete" "/v1/wallets/${WALLET_ID}/rotation/complete" "$LAST_TOKEN" "$complete_body"
  assert_status "rotation_complete" "$LAST_STATUS" "200" || return 1
  quoted_wallet="$(sql_literal "$WALLET_ID")"
  assert_db_scalar "db_wallet_version_after_rotation" "select wallet_version from wallets where id=${quoted_wallet};" "2" || return 1
  assert_db_scalar "db_active_key_wrapping_count_after_rotation" "select count(*) from wallet_key_wrappings where wallet_id=${quoted_wallet} and active=true;" "1" || return 1
  assert_db_scalar "db_revoked_key_wrapping_count_after_rotation" "select count(*) from wallet_key_wrappings where wallet_id=${quoted_wallet} and active=false and revoked_at is not null;" "3" || return 1
}

run_revoke_lifecycle() {
  local body options_body quoted_credential credential_id
  credential_id="${ROTATED_CREDENTIAL_ID:-$CREDENTIAL_ID}"
  body="${TMP_DIR}/credential-revoke.json"
  write_json '{"reason":"device_lost","expectedWalletVersion":2}' "$body"
  record_request_body "credential_revoke" "$body"
  http_post "credential_revoke" "/v1/wallets/${WALLET_ID}/credentials/${credential_id}/revoke" "$LAST_TOKEN" "$body"
  assert_status "credential_revoke" "$LAST_STATUS" "200" || return 1
  quoted_credential="$(sql_literal "$credential_id")"
  assert_db_scalar "db_credential_revoked" "select count(*) from webauthn_credentials where id=${quoted_credential} and revoked_at is not null and revoke_reason='device_lost';" "1" || return 1
  options_body="${TMP_DIR}/post-revoke-unlock-options.json"
  write_json '{}' "$options_body"
  http_post "post_revoke_unlock_options" "/v1/wallets/${WALLET_ID}/unlock/options" "$LAST_TOKEN" "$options_body"
  assert_status "post_revoke_unlock_options" "$LAST_STATUS" "409" || return 1
}
