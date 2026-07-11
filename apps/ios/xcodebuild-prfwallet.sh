#!/bin/bash
set -euo pipefail

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
XCRUN=/usr/bin/xcrun
RUBY=/usr/bin/ruby
XCODEBUILD=$($XCRUN --find xcodebuild)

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
args=()
has_destination=false
while (($# > 0)); do
  if [[ "$1" == "-destination" ]]; then
    (($# >= 2)) || { echo "Missing value for -destination" >&2; exit 64; }
    requested_destination=$2
    shift 2
    if [[ "$requested_destination" == *"platform=iOS Simulator"* && "$requested_destination" == *"name=iPhone 16"* ]]; then
      args+=("-destination" "platform=iOS Simulator,id=$simulator_udid")
    else
      args+=("-destination" "$requested_destination")
    fi
    has_destination=true
  else
    args+=("$1")
    shift
  fi
done

if [[ "$has_destination" == false ]]; then
  args+=("-destination" "platform=iOS Simulator,id=$simulator_udid")
fi

printf 'PRFWallet iOS destination: name=%s runtime=%s id=%s\n' \
  "$simulator_name" "$runtime_identifier" "$simulator_udid"
cd "$ROOT_DIR/apps/ios"
exec "$XCODEBUILD" "${args[@]}"
