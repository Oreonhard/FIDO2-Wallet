record_status() {
  HTTP_TOTAL=$((HTTP_TOTAL + 1))
  case "$1" in
    200) HTTP_200=$((HTTP_200 + 1)) ;;
    201) HTTP_201=$((HTTP_201 + 1)) ;;
    400) HTTP_400=$((HTTP_400 + 1)) ;;
    403) HTTP_403=$((HTTP_403 + 1)) ;;
    404) HTTP_404=$((HTTP_404 + 1)) ;;
    409) HTTP_409=$((HTTP_409 + 1)) ;;
  esac
}

http_post() {
  local label="$1"
  local path="$2"
  local token="$3"
  local body_file="$4"
  local response_file="${TMP_DIR}/${label}.response.json"
  local status
  if [ -n "$token" ]; then
    status="$(curl -sS -o "$response_file" -w '%{http_code}' --max-time 10 \
      -H 'content-type: application/json' -H "authorization: Bearer ${token}" \
      --data @"$body_file" "http://127.0.0.1:${PORT}${path}" 2>>"$EVIDENCE" || true)"
  else
    status="$(curl -sS -o "$response_file" -w '%{http_code}' --max-time 10 \
      -H 'content-type: application/json' --data @"$body_file" \
      "http://127.0.0.1:${PORT}${path}" 2>>"$EVIDENCE" || true)"
  fi
  LAST_STATUS="$status"
  record_status "$status"
  evidence_line "http_${label}_status=$status path=$path"
  evidence_line "http_${label}_body_redacted<<JSON"
  redact_json_file "$response_file" >> "$EVIDENCE"
  evidence_line "JSON"
}

assert_status() {
  local label="$1"
  local actual="$2"
  local expected="$3"
  if [ "$actual" = "$expected" ]; then
    ASSERTIONS=$((ASSERTIONS + 1))
    evidence_line "ASSERT_OK ${label}_status=$actual"
    return 0
  fi
  evidence_line "ASSERT_FAIL ${label}_status actual=$actual expected=$expected"
  FAILED=1
  return 1
}

assert_status_one_of() {
  local label="$1"
  local actual="$2"
  shift 2
  local expected
  for expected in "$@"; do
    if [ "$actual" = "$expected" ]; then
      ASSERTIONS=$((ASSERTIONS + 1))
      evidence_line "ASSERT_OK ${label}_status=$actual"
      return 0
    fi
  done
  evidence_line "ASSERT_FAIL ${label}_status actual=$actual expected=$*"
  FAILED=1
  return 1
}

require_setup_status() {
  local label="$1"
  local actual="$2"
  local expected="$3"
  if [ "$actual" = "$expected" ]; then
    evidence_line "SETUP_OK ${label}_status=$actual"
    return 0
  fi
  evidence_line "SETUP_FAIL ${label}_status actual=$actual expected=$expected"
  FAILED=1
  return 1
}
