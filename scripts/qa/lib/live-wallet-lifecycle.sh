assert_db_scalar() {
  local label="$1"
  local query="$2"
  local expected="$3"
  local actual
  actual="$(psql_scalar "$query" 2>/dev/null || true)"
  if [ "$actual" = "$expected" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK ${label}=${actual}"
    return 0
  fi
  evidence_line "ASSERT_FAIL ${label} actual=${actual:-missing} expected=$expected"
  FAILED=1
  return 1
}

record_lifecycle_db_material_observables() {
  local wallet_id="$1"
  local quoted rows
  quoted="$(sql_literal "$wallet_id")"
  rows="$(psql_scalar "
select 'wallets.encrypted_blob' || E'\t' || coalesce(encrypted_blob, '') from wallets where id=${quoted}
union all select 'wallets.encrypted_blob_nonce' || E'\t' || coalesce(encrypted_blob_nonce, '') from wallets where id=${quoted}
union all select 'wallets.encrypted_blob_aad_hash' || E'\t' || coalesce(encrypted_blob_aad_hash, '') from wallets where id=${quoted}
union all select 'wallet_key_wrappings.' || id || '.wrapped_dek' || E'\t' || wrapped_dek from wallet_key_wrappings where wallet_id=${quoted}
union all select 'wallet_key_wrappings.' || id || '.wrapped_dek_nonce' || E'\t' || wrapped_dek_nonce from wallet_key_wrappings where wallet_id=${quoted}
union all select 'wallet_key_wrappings.' || id || '.wrapped_dek_aad_hash' || E'\t' || wrapped_dek_aad_hash from wallet_key_wrappings where wallet_id=${quoted}
union all select 'wallet_recovery_wrappings.' || id || '.kdf_salt' || E'\t' || kdf_salt from wallet_recovery_wrappings where wallet_id=${quoted}
union all select 'wallet_recovery_wrappings.' || id || '.wrapped_dek' || E'\t' || wrapped_dek from wallet_recovery_wrappings where wallet_id=${quoted}
union all select 'wallet_recovery_wrappings.' || id || '.wrapped_dek_nonce' || E'\t' || wrapped_dek_nonce from wallet_recovery_wrappings where wallet_id=${quoted}
union all select 'wallet_recovery_wrappings.' || id || '.wrapped_dek_aad_hash' || E'\t' || wrapped_dek_aad_hash from wallet_recovery_wrappings where wallet_id=${quoted}
union all select 'device_pairing_sessions.' || id || '.encrypted_dek_for_new_device' || E'\t' || coalesce(encrypted_dek_for_new_device, '') from device_pairing_sessions where wallet_id=${quoted}
union all select 'device_pairing_sessions.' || id || '.encrypted_dek_nonce' || E'\t' || coalesce(encrypted_dek_nonce, '') from device_pairing_sessions where wallet_id=${quoted}
union all select 'device_pairing_sessions.' || id || '.encrypted_dek_aad_hash' || E'\t' || coalesce(encrypted_dek_aad_hash, '') from device_pairing_sessions where wallet_id=${quoted}
union all select 'device_pairing_sessions.' || id || '.encrypted_dek_hash' || E'\t' || coalesce(encrypted_dek_hash, '') from device_pairing_sessions where wallet_id=${quoted}
order by 1;" 2>/dev/null || true)"
  DB_MATERIAL_ROWS="$rows" node --input-type=module <<'NODE' >> "$EVIDENCE"
import { createHash } from "node:crypto"
for (const line of (process.env.DB_MATERIAL_ROWS ?? "").split("\n")) {
  if (line.length === 0) continue
  const tab = line.indexOf("\t")
  const label = line.slice(0, tab)
  const value = line.slice(tab + 1)
  if (value.length === 0) {
    console.log(`DB_MATERIAL ${label} stored=missing`)
    continue
  }
  const decoded = Buffer.from(value, "base64url")
  const hash = createHash("sha256").update(decoded).digest("base64url")
  console.log(`DB_MATERIAL ${label} decoded_length=${decoded.byteLength} sha256=${hash}`)
}
NODE
}

run_lifecycle_happy() {
  RECOVERED_CREDENTIAL_ID=""
  prepare_completed_wallet || return 1
  run_unlock_options || return 1
  run_recovery_lifecycle || return 1
  run_pairing_lifecycle || return 1
  run_rotation_lifecycle || return 1
  run_revoke_lifecycle || return 1
  record_lifecycle_db_material_observables "$WALLET_ID"
  record_wallet_db_state "$WALLET_ID"
}
