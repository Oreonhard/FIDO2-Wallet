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
        "KEYCHAIN_HARNESS_OBSERVABLE rawSecItemAddStatus=\(rawAddStatus) "
          + "productionWriteRead=1 storedVersion=7 deviceOnly=1 lowerReject=1 "
          + "deleteStatus=\(deleteStatus) cleanupMissing=\(cleanupMissing ? 1 : 0)"
      )
      return deleteStatus == errSecSuccess && cleanupMissing ? 0 : 6
    } catch {
      print("KEYCHAIN_HARNESS_FAILURE error=\(error)")
      return 7
    }
  }

  private static func rejectsLowerVersion(store: KeychainWalletVersionStore, walletID: String) async
    -> Bool
  {
    do {
      try await WalletRollbackGuard(versionStore: store).validate(
        walletID: walletID, walletVersion: 6)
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
