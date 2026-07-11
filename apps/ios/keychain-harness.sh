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

sdk_path=$($XCRUN --sdk iphonesimulator --show-sdk-path)
build_dir=.build/keychain-harness
harness_source=$build_dir/KeychainHarness.swift
project_dir=$build_dir/PRFWalletKeychainHarness.xcodeproj
derived_data=$build_dir/DerivedData
app_dir=$derived_data/Build/Products/Debug-iphonesimulator/PRFWalletKeychainHarness.app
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
cat > "$harness_source" <<'SWIFT'
import Darwin
import Foundation
import Security
import UIKit

@main
final class KeychainHarnessAppDelegate: UIResponder, UIApplicationDelegate {
  func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
  ) -> Bool {
    Task {
      let status = await KeychainHarness.run()
      fflush(stdout)
      fflush(stderr)
      exit(status)
    }
    return true
  }
}

enum KeychainHarness {
  static func run() async -> Int32 {
    let suffix = UUID().uuidString
    let service = "PRFWalletKeychainHarness.\(suffix)"
    let rawService = "\(service).raw"
    let walletID = "wallet_keychain_harness_\(suffix)"
    defer {
      _ = delete(service: service, walletID: walletID)
      _ = delete(service: rawService, walletID: walletID)
    }

    let rawAddStatus = addRawProbe(service: rawService, walletID: walletID)
    guard rawAddStatus == errSecSuccess else {
      print("KEYCHAIN_HARNESS_FAILURE rawSecItemAddStatus=\(rawAddStatus)")
      return 2
    }

    do {
      let firstStore = KeychainWalletVersionStore(service: service)
      try await firstStore.storeLastSeenWalletVersion(7, walletID: walletID)

      let secondStore = KeychainWalletVersionStore(service: service)
      let storedVersion = try await secondStore.lastSeenWalletVersion(walletID: walletID)
      guard storedVersion == 7 else {
        print("KEYCHAIN_HARNESS_FAILURE storedVersion=\(storedVersion ?? -1)")
        return 3
      }

      let accessible = try accessibleValue(service: service, walletID: walletID)
      guard accessible == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String else {
        print("KEYCHAIN_HARNESS_FAILURE accessible=\(accessible)")
        return 4
      }

      guard await rejectsLowerVersion(store: secondStore, walletID: walletID) else {
        print("KEYCHAIN_HARNESS_FAILURE lowerReject=0")
        return 5
      }

      let deleteStatus = delete(service: service, walletID: walletID)
      let cleanupMissing = try await secondStore.lastSeenWalletVersion(walletID: walletID) == nil
      print(
        "KEYCHAIN_HARNESS_OBSERVABLE rawSecItemAddStatus=\(rawAddStatus) " +
          "productionWriteRead=1 storedVersion=7 deviceOnly=1 lowerReject=1 " +
          "deleteStatus=\(deleteStatus) cleanupMissing=\(cleanupMissing ? 1 : 0)"
      )
      return deleteStatus == errSecSuccess && cleanupMissing ? 0 : 6
    } catch {
      print("KEYCHAIN_HARNESS_FAILURE error=\(error)")
      return 7
    }
  }

  private static func rejectsLowerVersion(store: KeychainWalletVersionStore, walletID: String) async -> Bool {
    do {
      try await WalletRollbackGuard(versionStore: store).validate(walletID: walletID, walletVersion: 6)
      return false
    } catch WalletCreateUnlockError.rollbackDetected {
      return true
    } catch {
      return false
    }
  }

  private static func addRawProbe(service: String, walletID: String) -> OSStatus {
    var item = baseQuery(service: service, walletID: walletID)
    item[kSecValueData as String] = Data("7".utf8)
    item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    return SecItemAdd(item as CFDictionary, nil)
  }

  private static func accessibleValue(service: String, walletID: String) throws -> String {
    var query = baseQuery(service: service, walletID: walletID)
    query[kSecReturnAttributes as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess,
      let attributes = item as? [String: Any],
      let accessible = attributes[kSecAttrAccessible as String] as? String
    else {
      throw WalletCreateUnlockError.keychainFailed(status)
    }
    return accessible
  }

  private static func delete(service: String, walletID: String) -> OSStatus {
    SecItemDelete(baseQuery(service: service, walletID: walletID) as CFDictionary)
  }

  private static func baseQuery(service: String, walletID: String) -> [String: Any] {
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: walletID,
    ]
    if #available(iOS 13.0, *) {
      query[kSecUseDataProtectionKeychain as String] = true
    }
    return query
  }
}
SWIFT

cat > "$project_dir/project.pbxproj" <<'PBX'
// !$*UTF8*$!
{
  archiveVersion = 1;
  classes = {};
  objectVersion = 56;
  objects = {
    000000000000000000000001 = {
      isa = PBXProject;
      attributes = {
        LastSwiftUpdateCheck = 2620;
        LastUpgradeCheck = 2620;
        TargetAttributes = {
          000000000000000000000002 = {
            CreatedOnToolsVersion = 26.2;
          };
        };
      };
      buildConfigurationList = 000000000000000000000050;
      compatibilityVersion = "Xcode 14.0";
      developmentRegion = en;
      hasScannedForEncodings = 0;
      knownRegions = (en, Base);
      mainGroup = 000000000000000000000003;
      productRefGroup = 000000000000000000000004;
      projectDirPath = "";
      projectRoot = "";
      targets = (000000000000000000000002);
    };
    000000000000000000000002 = {
      isa = PBXNativeTarget;
      buildConfigurationList = 000000000000000000000060;
      buildPhases = (000000000000000000000070, 000000000000000000000071, 000000000000000000000072);
      buildRules = ();
      dependencies = ();
      name = PRFWalletKeychainHarness;
      productName = PRFWalletKeychainHarness;
      productReference = 000000000000000000000005;
      productType = "com.apple.product-type.application";
    };
    000000000000000000000003 = {
      isa = PBXGroup;
      children = (000000000000000000000006, 000000000000000000000004);
      sourceTree = "<group>";
    };
    000000000000000000000004 = {
      isa = PBXGroup;
      children = (000000000000000000000005);
      name = Products;
      sourceTree = "<group>";
    };
    000000000000000000000005 = {
      isa = PBXFileReference;
      explicitFileType = wrapper.application;
      includeInIndex = 0;
      path = PRFWalletKeychainHarness.app;
      sourceTree = BUILT_PRODUCTS_DIR;
    };
    000000000000000000000006 = {
      isa = PBXGroup;
      children = (
        000000000000000000000101,
        000000000000000000000102,
        000000000000000000000103,
        000000000000000000000104,
        000000000000000000000105,
        000000000000000000000106,
        000000000000000000000107,
        000000000000000000000108,
        000000000000000000000109,
        00000000000000000000010A,
        00000000000000000000010B,
        00000000000000000000010C,
        00000000000000000000010D,
        00000000000000000000010E,
        00000000000000000000010F
      );
      name = Sources;
      sourceTree = "<group>";
    };
    000000000000000000000101 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/PRFWalletCreateUnlockService.swift"; sourceTree = "<group>"; };
    000000000000000000000102 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/PasskeyPRFProvider.swift"; sourceTree = "<group>"; };
    000000000000000000000103 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/ServerVerifyExtensionSanitizer.swift"; sourceTree = "<group>"; };
    000000000000000000000104 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/ServerVerifyFields.swift"; sourceTree = "<group>"; };
    000000000000000000000105 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/ServerVerifyInputGuard.swift"; sourceTree = "<group>"; };
    000000000000000000000106 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/ServerVerifyPayloadBuilder.swift"; sourceTree = "<group>"; };
    000000000000000000000107 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/StrictJSONObjectParser.swift"; sourceTree = "<group>"; };
    000000000000000000000108 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/WalletBase64URL.swift"; sourceTree = "<group>"; };
    000000000000000000000109 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/WalletContracts.swift"; sourceTree = "<group>"; };
    00000000000000000000010A = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/WalletCrypto.swift"; sourceTree = "<group>"; };
    00000000000000000000010B = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/WalletRollbackGuard.swift"; sourceTree = "<group>"; };
    00000000000000000000010C = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/WalletServerPayloadEncoder.swift"; sourceTree = "<group>"; };
    00000000000000000000010D = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/WalletRuntimeProtocols.swift"; sourceTree = "<group>"; };
    00000000000000000000010E = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "../../PRFWallet/PRFWalletCreateUnlockCrypto.swift"; sourceTree = "<group>"; };
    00000000000000000000010F = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "KeychainHarness.swift"; sourceTree = "<group>"; };
    000000000000000000000201 = { isa = PBXBuildFile; fileRef = 000000000000000000000101; };
    000000000000000000000202 = { isa = PBXBuildFile; fileRef = 000000000000000000000102; };
    000000000000000000000203 = { isa = PBXBuildFile; fileRef = 000000000000000000000103; };
    000000000000000000000204 = { isa = PBXBuildFile; fileRef = 000000000000000000000104; };
    000000000000000000000205 = { isa = PBXBuildFile; fileRef = 000000000000000000000105; };
    000000000000000000000206 = { isa = PBXBuildFile; fileRef = 000000000000000000000106; };
    000000000000000000000207 = { isa = PBXBuildFile; fileRef = 000000000000000000000107; };
    000000000000000000000208 = { isa = PBXBuildFile; fileRef = 000000000000000000000108; };
    000000000000000000000209 = { isa = PBXBuildFile; fileRef = 000000000000000000000109; };
    00000000000000000000020A = { isa = PBXBuildFile; fileRef = 00000000000000000000010A; };
    00000000000000000000020B = { isa = PBXBuildFile; fileRef = 00000000000000000000010B; };
    00000000000000000000020C = { isa = PBXBuildFile; fileRef = 00000000000000000000010C; };
    00000000000000000000020D = { isa = PBXBuildFile; fileRef = 00000000000000000000010D; };
    00000000000000000000020E = { isa = PBXBuildFile; fileRef = 00000000000000000000010E; };
    00000000000000000000020F = { isa = PBXBuildFile; fileRef = 00000000000000000000010F; };
    000000000000000000000070 = {
      isa = PBXSourcesBuildPhase;
      buildActionMask = 2147483647;
      files = (
        000000000000000000000201,
        000000000000000000000202,
        000000000000000000000203,
        000000000000000000000204,
        000000000000000000000205,
        000000000000000000000206,
        000000000000000000000207,
        000000000000000000000208,
        000000000000000000000209,
        00000000000000000000020A,
        00000000000000000000020B,
        00000000000000000000020C,
        00000000000000000000020D,
        00000000000000000000020E,
        00000000000000000000020F
      );
      runOnlyForDeploymentPostprocessing = 0;
    };
    000000000000000000000071 = { isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
    000000000000000000000072 = { isa = PBXResourcesBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
    000000000000000000000050 = {
      isa = XCConfigurationList;
      buildConfigurations = (000000000000000000000051, 000000000000000000000052);
      defaultConfigurationIsVisible = 0;
      defaultConfigurationName = Debug;
    };
    000000000000000000000060 = {
      isa = XCConfigurationList;
      buildConfigurations = (000000000000000000000061, 000000000000000000000062);
      defaultConfigurationIsVisible = 0;
      defaultConfigurationName = Debug;
    };
    000000000000000000000051 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; }; };
    000000000000000000000052 = { isa = XCBuildConfiguration; name = Release; buildSettings = { SDKROOT = iphoneos; }; };
    000000000000000000000061 = {
      isa = XCBuildConfiguration;
      name = Debug;
      buildSettings = {
        CODE_SIGN_ENTITLEMENTS = "../../KeychainHarness/KeychainHarness.entitlements";
        CODE_SIGN_IDENTITY = "-";
        CODE_SIGN_STYLE = Manual;
        DEVELOPMENT_TEAM = 9TKT2BJHQF;
        GENERATE_INFOPLIST_FILE = NO;
        INFOPLIST_FILE = "../../KeychainHarness/Info.plist";
        IPHONEOS_DEPLOYMENT_TARGET = 18.0;
        LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
        PRODUCT_BUNDLE_IDENTIFIER = com.raonsecure.prfwallet.keychainharness;
        PRODUCT_NAME = PRFWalletKeychainHarness;
        SUPPORTED_PLATFORMS = "iphonesimulator iphoneos";
        SWIFT_VERSION = 6.0;
        TARGETED_DEVICE_FAMILY = 1;
      };
    };
    000000000000000000000062 = {
      isa = XCBuildConfiguration;
      name = Release;
      buildSettings = {
        CODE_SIGN_ENTITLEMENTS = "../../KeychainHarness/KeychainHarness.entitlements";
        CODE_SIGN_IDENTITY = "-";
        CODE_SIGN_STYLE = Manual;
        DEVELOPMENT_TEAM = 9TKT2BJHQF;
        GENERATE_INFOPLIST_FILE = NO;
        INFOPLIST_FILE = "../../KeychainHarness/Info.plist";
        IPHONEOS_DEPLOYMENT_TARGET = 18.0;
        LD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
        PRODUCT_BUNDLE_IDENTIFIER = com.raonsecure.prfwallet.keychainharness;
        PRODUCT_NAME = PRFWalletKeychainHarness;
        SUPPORTED_PLATFORMS = "iphonesimulator iphoneos";
        SWIFT_VERSION = 6.0;
        TARGETED_DEVICE_FAMILY = 1;
      };
    };
  };
  rootObject = 000000000000000000000001;
}
PBX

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
