#!/bin/bash
set -euo pipefail

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
XCRUN=/usr/bin/xcrun
RUBY=/usr/bin/ruby

selection=$(
  $XCRUN simctl list devices available -j | $RUBY -rjson -e '
    devices = JSON.parse(STDIN.read).fetch("devices", {})
    matches = devices.flat_map do |runtime, entries|
      match = runtime.match(/iOS-(\d+)-(\d+)/)
      version = match && [match[1], match[2]]
      next [] unless version && version[0].to_i >= 18
      entries.select do |device|
        device["isAvailable"] && device["name"] == "iPhone 16"
      end.map do |device|
        [version.map(&:to_i), runtime, device.fetch("udid"), device.fetch("name")]
      end
    end
    abort "No available iPhone 16 simulator with iOS 18 or newer" if matches.empty?
    selected = matches.min_by { |version, runtime, udid, _| [version, runtime, udid] }
    puts [selected[1], selected[2], selected[3]].join("|")
  '
)

IFS='|' read -r runtime_identifier simulator_udid simulator_name <<< "$selection"
cd "$ROOT_DIR/apps/ios"

build_dir=.build/keychain-harness
harness_source=$build_dir/KeychainHarness.swift
project_dir=$build_dir/PRFWalletKeychainHarness.xcodeproj
project_file=$project_dir/project.pbxproj
derived_data=$build_dir/DerivedData
app_dir=$derived_data/Build/Products/Debug-iphonesimulator/PRFWalletKeychainHarness.app
fixture_dir=KeychainHarness
bundle_id=com.raonsecure.prfwallet.keychainharness
active_child_pid=
active_child_label=
child_terminated=0
cleanup_started=0
requested_exit_code=

terminate_descendants() {
  local parent_pid=$1
  local signal=$2
  local child_pid
  for child_pid in $(pgrep -P "$parent_pid" 2>/dev/null || true); do
    terminate_descendants "$child_pid" "$signal"
    kill "-$signal" "$child_pid" >/dev/null 2>&1 || true
  done
}

terminate_active_child() {
  [ -n "$active_child_pid" ] || return 0
  local pid=$active_child_pid
  local label=$active_child_label
  active_child_pid=
  active_child_label=
  kill -0 "$pid" >/dev/null 2>&1 || {
    wait "$pid" 2>/dev/null || true
    return 0
  }

  child_terminated=1
  local child_pgid shell_pgid
  child_pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ' || true)
  shell_pgid=$(ps -o pgid= -p "$$" 2>/dev/null | tr -d ' ' || true)
  if [ -n "$child_pgid" ] && [ "$child_pgid" != "$shell_pgid" ]; then
    kill -TERM "-$child_pgid" >/dev/null 2>&1 || true
  else
    terminate_descendants "$pid" TERM
    kill -TERM "$pid" >/dev/null 2>&1 || true
  fi

  local attempt
  for attempt in $(seq 1 20); do
    kill -0 "$pid" >/dev/null 2>&1 || break
    sleep 0.1
  done
  if kill -0 "$pid" >/dev/null 2>&1; then
    if [ -n "$child_pgid" ] && [ "$child_pgid" != "$shell_pgid" ]; then
      kill -KILL "-$child_pgid" >/dev/null 2>&1 || true
    else
      terminate_descendants "$pid" KILL
      kill -KILL "$pid" >/dev/null 2>&1 || true
    fi
  fi
  wait "$pid" 2>/dev/null || true
  printf 'KEYCHAIN_HARNESS_CHILD_TERMINATED label=%s pid=%s pgid=%s\n' "$label" "$pid" "${child_pgid:-unknown}"
}

run_child() {
  local label=$1
  shift
  "$RUBY" -e 'Process.setpgrp; exec(*ARGV)' -- "$@" &
  active_child_pid=$!
  active_child_label=$label
  local child_pgid
  child_pgid=$(ps -o pgid= -p "$active_child_pid" 2>/dev/null | tr -d ' ' || true)
  printf 'KEYCHAIN_HARNESS_CHILD_START label=%s pid=%s pgid=%s\n' "$label" "$active_child_pid" "${child_pgid:-unknown}"
  set +e
  wait "$active_child_pid"
  local child_status=$?
  set -e
  printf 'KEYCHAIN_HARNESS_CHILD_EXIT label=%s status=%s\n' "$label" "$child_status"
  active_child_pid=
  active_child_label=
  return "$child_status"
}

handle_signal() {
  local signal_name=$1
  local signal_code=$2
  trap - INT TERM
  requested_exit_code=$signal_code
  printf 'KEYCHAIN_HARNESS_SIGNAL signal=%s exitCode=%s activeChild=%s\n' \
    "$signal_name" "$signal_code" "${active_child_label:-none}"
  terminate_active_child
  exit "$signal_code"
}

cleanup() {
  local exit_code=$?
  local original_exit_code=$exit_code
  if [ -n "$requested_exit_code" ]; then
    exit_code=$requested_exit_code
  fi
  if [ "$cleanup_started" = 1 ]; then
    exit "$exit_code"
  fi
  cleanup_started=1
  trap - EXIT INT TERM
  set +e
  terminate_active_child

  local cleanup_status=0
  local boot_status=0
  local uninstall_status=0
  local app_absent_status=1
  local app_absent=0
  local app_absent_streak=0
  local attempt

  $XCRUN simctl boot "$simulator_udid" >/dev/null 2>&1 || true
  $XCRUN simctl bootstatus "$simulator_udid" -b >/dev/null 2>&1 || boot_status=$?
  if [ "$boot_status" -ne 0 ]; then
    cleanup_status=$boot_status
  else
    for attempt in $(seq 1 20); do
      $XCRUN simctl uninstall "$simulator_udid" "$bundle_id" >/dev/null 2>&1
      uninstall_status=$?
      $XCRUN simctl get_app_container "$simulator_udid" "$bundle_id" app >/dev/null 2>&1
      app_absent_status=$?
      if [ "$app_absent_status" -ne 0 ]; then
        app_absent_streak=$((app_absent_streak + 1))
      else
        app_absent_streak=0
      fi
      [ "$app_absent_streak" -ge 3 ] && break
      sleep 0.5
    done
  fi
  [ "$app_absent_streak" -ge 3 ] && app_absent=1
  if [ "$app_absent" -ne 1 ]; then
    cleanup_status=70
  fi

  local shutdown_status=0
  $XCRUN simctl shutdown "$simulator_udid" >/dev/null 2>&1 || shutdown_status=$?
  if [ "$shutdown_status" -ne 0 ]; then
    cleanup_status=$shutdown_status
  fi

  rm -rf "$build_dir"
  rmdir .build >/dev/null 2>&1 || true
  if [ -e "$build_dir" ] || [ -e "$project_dir" ] || [ -e "$derived_data" ]; then
    cleanup_status=71
  fi

  local live_child_count=0
  live_child_count=$(pgrep -P "$$" 2>/dev/null | wc -l | tr -d ' ')
  printf 'KEYCHAIN_HARNESS_CLEANUP originalExit=%s requestedExit=%s childTerminated=%s bootStatus=%s uninstallStatus=%s appAbsentStatus=%s appAbsent=%s appAbsentStableCount=%s buildDir=%s xcodeproj=%s derivedData=%s topBuild=%s simulatorShutdownStatus=%s liveChildCount=%s cleanupStatus=%s\n' \
    "$original_exit_code" \
    "${requested_exit_code:-none}" \
    "$child_terminated" \
    "$boot_status" \
    "$uninstall_status" \
    "$app_absent_status" \
    "$app_absent" \
    "$app_absent_streak" \
    "$([ ! -e "$build_dir" ] && echo removed || echo present)" \
    "$([ ! -e "$project_dir" ] && echo removed || echo present)" \
    "$([ ! -e "$derived_data" ] && echo removed || echo present)" \
    "$([ ! -e .build ] && echo removed || echo present)" \
    "$shutdown_status" \
    "$live_child_count" \
    "$cleanup_status"
  if [ "$cleanup_status" -ne 0 ]; then
    exit "$cleanup_status"
  fi
  exit "$exit_code"
}
trap cleanup EXIT
trap 'handle_signal INT 130' INT
trap 'handle_signal TERM 143' TERM

rm -rf "$build_dir"
mkdir -p "$project_dir"
cp "$fixture_dir/KeychainHarness.swift" "$harness_source"
cp "$fixture_dir/project.pbxproj" "$project_file"

run_child xcodebuild "$XCRUN" xcodebuild \
  -project "$project_dir" \
  -scheme PRFWalletKeychainHarness \
  -configuration Debug \
  -sdk iphonesimulator \
  -destination "platform=iOS Simulator,id=$simulator_udid" \
  -derivedDataPath "$derived_data" \
  build

printf 'PRFWallet Keychain harness destination: name=%s runtime=%s id=%s\n' \
  "$simulator_name" "$runtime_identifier" "$simulator_udid"
/usr/bin/codesign -d --entitlements - "$app_dir" 2>&1

run_child simctl-boot "$XCRUN" simctl boot "$simulator_udid" >/dev/null 2>&1 || true
run_child simctl-bootstatus "$XCRUN" simctl bootstatus "$simulator_udid" -b >/dev/null
run_child simctl-install "$XCRUN" simctl install "$simulator_udid" "$app_dir"
run_child simctl-launch "$XCRUN" simctl launch --console --terminate-running-process \
  "$simulator_udid" \
  "$bundle_id"
