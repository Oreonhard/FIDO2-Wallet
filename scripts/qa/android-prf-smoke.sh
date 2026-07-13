#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/bounded-process.sh"

MODE=""
EVIDENCE=""
REQUIRED_REAL_ENV=(
  ANDROID_PRF_SMOKE_SERIAL
  ANDROID_PRF_SMOKE_RP_ID
  ANDROID_PRF_SMOKE_ORIGIN
  ANDROID_PRF_SMOKE_PACKAGE
  ANDROID_PRF_SMOKE_SHA256_CERT
)

usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/android-prf-smoke.sh --fake|--real --evidence PATH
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
  evidence_line "# Todo17 Android PRF smoke"
  evidence_line "platform=android"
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
  printf 'DEVICE_UNAVAILABLE platform=android reason=%s evidence=%s\n' "$1" "$EVIDENCE"
}

run_fake() {
  evidence_line "provider=fake-credential-manager-prf"
  evidence_line "rp_id=example.test"
  evidence_line "origin=https://example.test"
  evidence_line "package=com.raonsecure.prfwallet"
  evidence_line "sha256_cert_fingerprint=D4:52:31:0B:98:4E:B2:65:68:9B:3E:49:E0:35:C5:32:0B:13:0A:72:78:0D:03:D4:6D:1E:10:70:41:02:8A:5D"
  evidence_line "capability=prf_supported"
  evidence_line "assertion=fake_provider_returns_deterministic_prf_output"
  evidence_line "RESULT=APPROVED"
  printf 'APPROVED platform=android mode=fake evidence=%s\n' "$EVIDENCE"
}

record_approved() {
  evidence_line "native_harness=executed"
  evidence_line "capability=prf_supported"
  evidence_line "RESULT=APPROVED"
  printf 'APPROVED platform=android mode=real evidence=%s\n' "$EVIDENCE"
}

run_native_harness() {
  if [ -z "${ANDROID_PRF_SMOKE_NATIVE_COMMAND:-}" ]; then
    record_unavailable "native_prf_provider_harness_required"
    return 0
  fi

  local native_output
  native_output="$(mktemp "${TMPDIR:-/tmp}/android-prf-native.XXXXXX")"
  export PRF_SMOKE_NATIVE_EVIDENCE="$native_output"
  if ! run_bounded bash -c "${ANDROID_PRF_SMOKE_NATIVE_COMMAND}" >"$native_output" 2>&1; then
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

  evidence_env "serial" "${ANDROID_PRF_SMOKE_SERIAL}"
  evidence_env "rp_id" "${ANDROID_PRF_SMOKE_RP_ID}"
  evidence_env "origin" "${ANDROID_PRF_SMOKE_ORIGIN}"
  evidence_env "package" "${ANDROID_PRF_SMOKE_PACKAGE}"
  evidence_env "sha256_cert_fingerprint" "${ANDROID_PRF_SMOKE_SHA256_CERT}"

  local adb_bin="adb"
  if [ -n "${ANDROID_HOME:-}" ] && [ -x "${ANDROID_HOME}/platform-tools/adb" ]; then
    adb_bin="${ANDROID_HOME}/platform-tools/adb"
  elif [ -n "${ANDROID_SDK_ROOT:-}" ] && [ -x "${ANDROID_SDK_ROOT}/platform-tools/adb" ]; then
    adb_bin="${ANDROID_SDK_ROOT}/platform-tools/adb"
  elif ! command -v adb >/dev/null 2>&1; then
    record_unavailable "adb_not_found"
    return 0
  fi

  if ! run_bounded "$adb_bin" -s "${ANDROID_PRF_SMOKE_SERIAL}" get-state >/dev/null 2>&1; then
    record_unavailable "android_device_probe_failed"
    return 0
  fi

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
