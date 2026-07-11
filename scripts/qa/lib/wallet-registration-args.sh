usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/wallet-registration-flow.sh --case init-happy --port 43187 --user test-user-1 --device 'iPhone 16 Pro' --evidence PATH
       ./scripts/qa/wallet-registration-flow.sh --case forbidden-prf-cross-user --port 43187 --user-a test-user-1 --user-b test-user-2 --forbidden-fixture fixtures/forbidden-prf-registration.json --evidence PATH

Runs a disposable PostgreSQL 16 container and the local development server,
drives real HTTP calls, writes redacted evidence, and tears down all resources.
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
      --user) USER_ID="${2:-}"; shift 2 ;;
      --device) DEVICE="${2:-}"; shift 2 ;;
      --user-a) USER_A="${2:-}"; shift 2 ;;
      --user-b) USER_B="${2:-}"; shift 2 ;;
      --forbidden-fixture) FORBIDDEN_FIXTURE="${2:-}"; shift 2 ;;
      --evidence) EVIDENCE="${2:-}"; shift 2 ;;
      *) printf 'ERROR INVALID_ARGUMENT %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
  done
}

validate_args() {
  if [ "$CASE" != "init-happy" ] && [ "$CASE" != "forbidden-prf-cross-user" ]; then
    printf 'ERROR INVALID_ARGUMENT --case must be init-happy or forbidden-prf-cross-user\n' >&2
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
  case "$CASE" in
    init-happy)
      if [ -z "$USER_ID" ] || [ -z "$DEVICE" ]; then
        printf 'ERROR INVALID_ARGUMENT init-happy requires --user and --device\n' >&2
        exit 2
      fi
      ;;
    forbidden-prf-cross-user)
      if [ -z "$USER_A" ] || [ -z "$USER_B" ] || [ -z "$FORBIDDEN_FIXTURE" ]; then
        printf 'ERROR INVALID_ARGUMENT forbidden-prf-cross-user requires --user-a --user-b --forbidden-fixture\n' >&2
        exit 2
      fi
      if [ ! -f "$FORBIDDEN_FIXTURE" ]; then
        printf 'ERROR INVALID_ARGUMENT forbidden fixture not found\n' >&2
        exit 2
      fi
      ;;
  esac
}
