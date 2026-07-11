usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/wallet-complete-flow.sh --case happy --port 43187 --evidence PATH
       ./scripts/qa/wallet-complete-flow.sh --case forbidden-secret --forbidden walletDEK --forbidden prfOutput --port 43187 --evidence PATH

Runs a disposable PostgreSQL 16 container and the local test server, prepares
Todo7 wallet registration, drives Todo8 wallet completion HTTP calls, records
redacted evidence, and tears down all resources.
USAGE
}

fail() {
  printf 'ERROR %s\n' "$1" >&2
  FAILED=1
  return 1
}

valid_port() {
  [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --help|-h) usage; exit 0 ;;
      --case) CASE="${2:-}"; shift 2 ;;
      --port) PORT="${2:-}"; shift 2 ;;
      --forbidden) FORBIDDEN_SECRETS+=("${2:-}"); shift 2 ;;
      --evidence) EVIDENCE="${2:-}"; shift 2 ;;
      *) printf 'ERROR INVALID_ARGUMENT %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
  done
}

validate_args() {
  if [ "$CASE" != "happy" ] && [ "$CASE" != "forbidden-secret" ]; then
    printf 'ERROR INVALID_ARGUMENT --case must be happy or forbidden-secret\n' >&2
    usage >&2
    exit 2
  fi
  if ! valid_port "$PORT"; then
    printf 'ERROR INVALID_ARGUMENT --port must be 1..65535\n' >&2
    exit 2
  fi
  if [ -z "$EVIDENCE" ]; then
    printf 'ERROR INVALID_ARGUMENT --evidence is required\n' >&2
    exit 2
  fi
  if [ "$CASE" = "forbidden-secret" ] && [ "${#FORBIDDEN_SECRETS[@]}" -eq 0 ]; then
    printf 'ERROR INVALID_ARGUMENT forbidden-secret requires --forbidden\n' >&2
    exit 2
  fi
  local forbidden
  for forbidden in "${FORBIDDEN_SECRETS[@]+"${FORBIDDEN_SECRETS[@]}"}"; do
    case "$forbidden" in
      walletDEK|prfOutput) ;;
      *) printf 'ERROR INVALID_ARGUMENT unsupported --forbidden %s\n' "$forbidden" >&2; exit 2 ;;
    esac
  done
}
