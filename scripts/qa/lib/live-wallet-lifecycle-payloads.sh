lifecycle_payload() {
  local command="$1"
  shift
  (cd "$ROOT" && pnpm exec -- node --experimental-strip-types "${HELPER_DIR}/live-wallet-lifecycle-payloads.mjs" "$command" "$@")
}

assert_lifecycle_material() {
  local label="$1"
  local file="$2"
  local ledger="${TMP_DIR}/lifecycle-material-ledger.json"
  [ -f "$ledger" ] || write_json '[]' "$ledger"
  if (cd "$ROOT" && pnpm exec -- node --experimental-strip-types "${HELPER_DIR}/live-wallet-lifecycle-payloads.mjs" assert-material "$label" "$file" "$ledger" 2>>"$EVIDENCE"); then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK lifecycle_material_${label}"
    return 0
  fi
  evidence_line "ASSERT_FAIL lifecycle_material_${label}"
  FAILED=1
  return 1
}
