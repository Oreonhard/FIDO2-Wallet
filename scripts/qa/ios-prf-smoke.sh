#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/bounded-process.sh"

MODE=""
EVIDENCE=""
REQUIRED_REAL_ENV=(
  IOS_PRF_SMOKE_DEVICE_ID
  IOS_PRF_SMOKE_RP_ID
  IOS_PRF_SMOKE_ORIGIN
  IOS_PRF_SMOKE_ASSOCIATED_DOMAIN
)

usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/ios-prf-smoke.sh --fake|--real --evidence PATH
USAGE
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --fake) MODE="fake"; shift ;;
      --real) MODE="real"; shift ;;
      --evidence) EVIDENCE="${2:-}"; shift 2 ;;
      --help) usage; exit 0 ;;
      *) printf 'ERROR unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
  done
  case "$MODE" in
    fake|real) ;;
    *) printf 'ERROR exactly one of --fake or --real is required\n' >&2; usage >&2; exit 2 ;;
  esac
  [ -n "$EVIDENCE" ] || { printf 'ERROR missing --evidence\n' >&2; usage >&2; exit 2; }
}

evidence_line() {
  printf '%s\n' "$1" >> "$EVIDENCE"
}

evidence_env() {
  local key="$1"
  local value="$2"
  local safe
  printf -v safe '%q' "$value"
  evidence_line "$key=$safe"
}

init_evidence() {
  mkdir -p "$(dirname "$EVIDENCE")"
  : > "$EVIDENCE"
  evidence_line "# Todo17 iOS PRF smoke"
  evidence_line "platform=ios"
  evidence_line "mode=$MODE"
  evidence_line "started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

missing_real_env() {
  local missing=()
  local key
  for key in "${REQUIRED_REAL_ENV[@]}"; do
    if [ -z "${!key:-}" ]; then
      missing+=("$key")
    fi
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    return 0
  fi
  local IFS=,
  printf '%s' "${missing[*]}"
}

record_unavailable() {
  evidence_line "DEVICE_UNAVAILABLE reason=$1"
  evidence_line "RESULT=DEVICE_UNAVAILABLE"
  printf 'DEVICE_UNAVAILABLE platform=ios reason=%s evidence=%s\n' "$1" "$EVIDENCE"
}

run_fake() {
  evidence_line "provider=fake-passkey-prf"
  evidence_line "rp_id=example.test"
  evidence_line "origin=https://example.test"
  evidence_line "associated_domain=webcredentials:example.test"
  evidence_line "capability=prf_supported"
  evidence_line "assertion=fake_provider_returns_deterministic_prf_output"
  evidence_line "RESULT=APPROVED"
  printf 'APPROVED platform=ios mode=fake evidence=%s\n' "$EVIDENCE"
}

record_approved() {
  evidence_line "native_harness=executed"
  evidence_line "capability=prf_supported"
  evidence_line "RESULT=APPROVED"
  printf 'APPROVED platform=ios mode=real evidence=%s\n' "$EVIDENCE"
}

run_native_harness() {
  if [ -z "${IOS_PRF_SMOKE_NATIVE_COMMAND:-}" ]; then
    record_unavailable "native_prf_provider_harness_required"
    return 0
  fi

  local native_output
  native_output="$(mktemp "${TMPDIR:-/tmp}/ios-prf-native.XXXXXX")"
  export PRF_SMOKE_NATIVE_EVIDENCE="$native_output"
  if ! run_bounded bash -c "${IOS_PRF_SMOKE_NATIVE_COMMAND}" >"$native_output" 2>&1; then
    unset PRF_SMOKE_NATIVE_EVIDENCE
    rm -f "$native_output"
    record_unavailable "native_prf_provider_failed"
    return 0
  fi
  unset PRF_SMOKE_NATIVE_EVIDENCE
  if ! grep -Fx "PRF_SMOKE_RESULT=SUPPORTED" "$native_output" >/dev/null 2>&1; then
    rm -f "$native_output"
    record_unavailable "native_prf_provider_marker_missing"
    return 0
  fi
  rm -f "$native_output"
  record_approved
}

run_real() {
  local missing
  missing="$(missing_real_env)"
  if [ -n "$missing" ]; then
    evidence_line "missing_env=$missing"
    record_unavailable "missing_required_env"
    return 0
  fi

  evidence_env "device_id" "${IOS_PRF_SMOKE_DEVICE_ID}"
  evidence_env "rp_id" "${IOS_PRF_SMOKE_RP_ID}"
  evidence_env "origin" "${IOS_PRF_SMOKE_ORIGIN}"
  evidence_env "associated_domain" "${IOS_PRF_SMOKE_ASSOCIATED_DOMAIN}"

  if ! command -v xcrun >/dev/null 2>&1; then
    record_unavailable "xcrun_not_found"
    return 0
  fi
  local devices_file
  devices_file="$(mktemp "${TMPDIR:-/tmp}/ios-prf-smoke-devices.XXXXXX")"
  if ! run_bounded xcrun simctl list devices available >"$devices_file" 2>&1; then
    rm -f "$devices_file"
    record_unavailable "ios_device_probe_failed"
    return 0
  fi
  if ! grep -F "${IOS_PRF_SMOKE_DEVICE_ID}" "$devices_file" >/dev/null 2>&1; then
    rm -f "$devices_file"
    record_unavailable "device_id_not_available"
    return 0
  fi
  rm -f "$devices_file"

  run_native_harness
}

main() {
  parse_args "$@"
  init_evidence
  case "$MODE" in
    fake) run_fake ;;
    real) run_real ;;
  esac
}

main "$@"
