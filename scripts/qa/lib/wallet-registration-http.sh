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
  local raw_response_file="${TMP_DIR}/${label}.response.http"
  local header_file="${TMP_DIR}/${label}.response.headers"
  local response_file="${TMP_DIR}/${label}.response.json"
  local status
  evidence_line "http_${label}_curl_i_invocation=curl -sS -i --max-time 10 POST http://127.0.0.1:${PORT}${path} auth=$([ -n "$token" ] && printf bearer_redacted || printf none)"
  if [ -n "$token" ]; then
    status="$(curl -sS -i -o "$raw_response_file" -w '%{http_code}' --max-time 10 \
      -H 'content-type: application/json' -H "authorization: Bearer ${token}" \
      --data @"$body_file" "http://127.0.0.1:${PORT}${path}" 2>>"$EVIDENCE" || true)"
  else
    status="$(curl -sS -i -o "$raw_response_file" -w '%{http_code}' --max-time 10 \
      -H 'content-type: application/json' --data @"$body_file" \
      "http://127.0.0.1:${PORT}${path}" 2>>"$EVIDENCE" || true)"
  fi
  node --input-type=module - "$raw_response_file" "$header_file" "$response_file" <<'NODE'
import { readFileSync, writeFileSync } from "node:fs"
const raw = readFileSync(process.argv[2], "utf8")
let separator = raw.lastIndexOf("\r\n\r\n")
let separatorLength = 4
if (separator === -1) {
  separator = raw.lastIndexOf("\n\n")
  separatorLength = 2
}
if (separator === -1) {
  writeFileSync(process.argv[3], "")
  writeFileSync(process.argv[4], raw)
} else {
  writeFileSync(process.argv[3], raw.slice(0, separator).replaceAll("\r\n", "\n"))
  writeFileSync(process.argv[4], raw.slice(separator + separatorLength))
}
NODE
  LAST_STATUS="$status"
  record_status "$status"
  evidence_line "http_${label}_status=$status path=$path"
  evidence_line "http_${label}_transcript_redacted<<HTTP"
  sed -E \
    -e 's/(set-cookie: ).*/\1[REDACTED]/I' \
    -e 's/(authorization: ).*/\1[REDACTED]/I' \
    -e 's/Bearer [A-Za-z0-9._~-]+/Bearer [REDACTED]/g' \
    "$header_file" >> "$EVIDENCE" || true
  evidence_line ""
  redact_json_file "$response_file" >> "$EVIDENCE"
  evidence_line "HTTP"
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
