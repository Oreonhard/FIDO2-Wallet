psql_scalar() {
  "$RUNTIME" exec "$CONTAINER_NAME" psql -U prf_wallet_test -d prf_wallet_test -Atc "$1"
}

sql_literal() {
  node --input-type=module - "$1" <<'NODE'
const value = process.argv[2].replaceAll("'", "''")
process.stdout.write(`'${value}'`)
NODE
}

seed_user() {
  local quoted
  quoted="$(sql_literal "$1")"
  psql_scalar "insert into users(id) values (${quoted}) on conflict (id) do nothing;" >/dev/null
  evidence_line "db_user_seeded=$1"
}

assert_wallet_initializing() {
  local wallet_id="$1"
  local quoted
  quoted="$(sql_literal "$wallet_id")"
  local row
  row="$(psql_scalar "select status || ':' || wallet_version from wallets where id=${quoted};" 2>/dev/null || true)"
  if [ "$row" = "initializing:1" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK db_wallet_initializing_version1 wallet_id=$wallet_id"
    return 0
  fi
  evidence_line "ASSERT_FAIL db_wallet_initializing_version1 actual=${row:-missing}"
  FAILED=1
  return 1
}

assert_no_forbidden_columns() {
  local columns
  columns="$(psql_scalar "select table_name || '.' || column_name from information_schema.columns where table_schema='public' and column_name in ('prf_output','kek','wallet_dek','wallet_plaintext','seed','recovery_secret') order by 1;" 2>/dev/null || true)"
  if [ -z "$columns" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK db_forbidden_columns_absent"
    return 0
  fi
  evidence_line "ASSERT_FAIL db_forbidden_columns_present ${columns}"
  FAILED=1
  return 1
}
