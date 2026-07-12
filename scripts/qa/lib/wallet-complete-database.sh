record_wallet_db_state() {
  local wallet_id="$1"
  local quoted row blob_state wrapping_count active_wrapping_count
  quoted="$(sql_literal "$wallet_id")"
  row="$(psql_scalar "select status || ':' || wallet_version from wallets where id=${quoted};" 2>/dev/null || true)"
  blob_state="$(psql_scalar "select case when encrypted_blob is not null and encrypted_blob_nonce is not null and encrypted_blob_aad_hash is not null then 'stored' else 'missing' end from wallets where id=${quoted};" 2>/dev/null || true)"
  wrapping_count="$(psql_scalar "select count(*) from wallet_key_wrappings where wallet_id=${quoted};" 2>/dev/null || true)"
  active_wrapping_count="$(psql_scalar "select count(*) from wallet_key_wrappings where wallet_id=${quoted} and active=true;" 2>/dev/null || true)"
  evidence_line "db_state wallet_id=$wallet_id wallet=${row:-missing} encrypted_blob=${blob_state:-missing} key_wrappings=${wrapping_count:-unknown} active_key_wrappings=${active_wrapping_count:-unknown}"
}

assert_wallet_active() {
  local wallet_id="$1"
  local quoted row
  quoted="$(sql_literal "$wallet_id")"
  row="$(psql_scalar "select status || ':' || wallet_version from wallets where id=${quoted};" 2>/dev/null || true)"
  if [ "$row" = "active:1" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK db_wallet_active_version1 wallet_id=$wallet_id"
    return 0
  fi
  evidence_line "ASSERT_FAIL db_wallet_active_version1 actual=${row:-missing}"
  FAILED=1
  return 1
}

assert_encrypted_wallet_blob_stored() {
  local wallet_id="$1"
  local quoted stored
  quoted="$(sql_literal "$wallet_id")"
  stored="$(psql_scalar "select count(*) from wallets where id=${quoted} and encrypted_blob is not null and encrypted_blob_nonce is not null and encrypted_blob_aad_hash is not null and blob_version=1 and aead_alg='AES-GCM-256' and dek_id is not null;" 2>/dev/null || true)"
  if [ "$stored" = "1" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=$wallet_id"
    return 0
  fi
  evidence_line "ASSERT_FAIL db_encrypted_wallet_blob_stored actual=${stored:-missing}"
  FAILED=1
  return 1
}

assert_encrypted_wallet_blob_absent() {
  local wallet_id="$1"
  local quoted stored
  quoted="$(sql_literal "$wallet_id")"
  stored="$(psql_scalar "select count(*) from wallets where id=${quoted} and encrypted_blob is null and encrypted_blob_nonce is null and encrypted_blob_aad_hash is null and blob_version is null and aead_alg is null and dek_id is null;" 2>/dev/null || true)"
  if [ "$stored" = "1" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK db_encrypted_wallet_blob_absent wallet_id=$wallet_id"
    return 0
  fi
  evidence_line "ASSERT_FAIL db_encrypted_wallet_blob_absent actual=${stored:-missing}"
  FAILED=1
  return 1
}

assert_active_key_wrapping_count() {
  local wallet_id="$1"
  local expected="$2"
  local quoted count
  quoted="$(sql_literal "$wallet_id")"
  count="$(psql_scalar "select count(*) from wallet_key_wrappings where wallet_id=${quoted} and active=true;" 2>/dev/null || true)"
  if [ "$count" = "$expected" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK db_active_key_wrapping_count=$expected wallet_id=$wallet_id"
    return 0
  fi
  evidence_line "ASSERT_FAIL db_active_key_wrapping_count actual=${count:-missing} expected=$expected"
  FAILED=1
  return 1
}

assert_key_wrapping_material_stored() {
  local wallet_id="$1"
  local quoted stored
  quoted="$(sql_literal "$wallet_id")"
  stored="$(psql_scalar "select count(*) from wallet_key_wrappings where wallet_id=${quoted} and wallet_version=1 and active=true and prf_input is not null and prf_input_hash is not null and kdf_info_hash is not null and wrapped_dek is not null and wrapped_dek_nonce is not null and wrapped_dek_aad_hash is not null;" 2>/dev/null || true)"
  if [ "$stored" = "1" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK db_key_wrapping_material_stored wallet_id=$wallet_id"
    return 0
  fi
  evidence_line "ASSERT_FAIL db_key_wrapping_material_stored actual=${stored:-missing}"
  FAILED=1
  return 1
}

assert_forbidden_secret_not_stored() {
  local wallet_id="$1"
  local quoted count
  quoted="$(sql_literal "$wallet_id")"
  count="$(psql_scalar "select (select count(*) from wallets where id=${quoted} and ('RAW_FORBIDDEN_SENTINEL' in (encrypted_blob, encrypted_blob_nonce, encrypted_blob_aad_hash, dek_id))) + (select count(*) from wallet_key_wrappings where wallet_id=${quoted} and ('RAW_FORBIDDEN_SENTINEL' in (dek_id, prf_input, kdf_info, wrapped_dek, wrapped_dek_nonce)))::int;" 2>/dev/null || true)"
  if [ "$count" = "0" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK db_forbidden_secret_not_stored wallet_id=$wallet_id"
    return 0
  fi
  evidence_line "ASSERT_FAIL db_forbidden_secret_not_stored matches=${count:-missing}"
  FAILED=1
  return 1
}
