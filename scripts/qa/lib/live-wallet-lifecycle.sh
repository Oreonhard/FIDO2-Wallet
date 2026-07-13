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
const lines = []
for (const line of (process.env.DB_MATERIAL_ROWS ?? "").split("\n")) {
  if (line.length === 0) continue
  const tab = line.indexOf("\t")
  const label = line.slice(0, tab)
  const value = line.slice(tab + 1)
  if (value.length === 0) {
    lines.push(`DB_MATERIAL ${label} stored=missing`)
    continue
  }
  const decoded = Buffer.from(value, "base64url")
  const hash = createHash("sha256").update(decoded).digest("base64url")
  lines.push(`DB_MATERIAL ${label} decoded_length=${decoded.byteLength} sha256=${hash}`)
}
for (const line of lines) console.log(line)
console.log(`live_db_material_rows_sha256=${createHash("sha256").update(lines.join("\n")).digest("hex")}`)
NODE
}

live_db_only_projection_query() {
  local quoted_wallet_id="$1"
  cat <<SQL
with active_wrapping as (
  select *
  from wallet_key_wrappings
  where wallet_id=${quoted_wallet_id} and active=true
  order by created_at desc
  limit 1
)
select json_build_object(
  'schema_version', 'todo18.live-db-projection.v1',
  'projection_source', 'live_db_material',
  'wallet', json_build_object(
    'rp_id', 'wallet.example.test',
    'user_id', w.user_id,
    'wallet_id', w.id,
    'wallet_version', w.wallet_version,
    'blob_version', w.blob_version,
    'dek_id', w.dek_id,
    'aead_alg', w.aead_alg,
    'encrypted_blob', w.encrypted_blob,
    'encrypted_blob_nonce', w.encrypted_blob_nonce,
    'encrypted_blob_aad_hash', w.encrypted_blob_aad_hash
  ),
  'key_wrapping', json_build_object(
    'credential_id', k.credential_id,
    'dek_id', k.dek_id,
    'prf_input_hash', k.prf_input_hash,
    'kdf_alg', k.kdf_alg,
    'kdf_info_hash', k.kdf_info_hash,
    'wrapping_alg', k.wrapping_alg,
    'wrapping_version', k.wrapping_version,
    'wrapped_dek', k.wrapped_dek,
    'wrapped_dek_nonce', k.wrapped_dek_nonce,
    'wrapped_dek_aad_hash', k.wrapped_dek_aad_hash
  )
)
from wallets w
join active_wrapping k on k.wallet_id = w.id
where w.id=${quoted_wallet_id};
SQL
}

record_live_db_only_projection() {
  local wallet_id="$1"
  local quoted projection query query_sha256
  quoted="$(sql_literal "$wallet_id")"
  query="$(live_db_only_projection_query "$quoted")"
  query_sha256="$(LIVE_DB_PROJECTION_QUERY="$query" node --input-type=module <<'NODE'
import { createHash } from "node:crypto"
process.stdout.write(createHash("sha256").update(process.env.LIVE_DB_PROJECTION_QUERY ?? "").digest("hex"))
NODE
)"
  projection="$(psql_scalar "$query" 2>/dev/null || true)"
  if [ -z "$projection" ]; then
    evidence_line "ASSERT_FAIL live_db_only_projection_stored wallet_id=$wallet_id"
    FAILED=1
    return 1
  fi
  ASSERTIONS=$((ASSERTIONS + 1))
  evidence_line "ASSERT_OK live_db_only_projection_stored wallet_id=$wallet_id"
  evidence_line "live_db_projection_exporter=live-wallet-lifecycle.record_live_db_only_projection"
  evidence_line "live_db_projection_query_sha256=$query_sha256"
  evidence_line "LIVE_DB_ONLY_PROJECTION<<JSON"
  printf '%s\n' "$projection" >> "$EVIDENCE"
  evidence_line "JSON"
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
  record_live_db_only_projection "$WALLET_ID"
  record_wallet_db_state "$WALLET_ID"
}
