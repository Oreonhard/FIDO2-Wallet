import Foundation
import Security

public struct WalletRollbackGuard: Sendable {
  private let versionStore: WalletVersionStore

  public init(versionStore: WalletVersionStore) {
    self.versionStore = versionStore
  }

  public func validate(walletID: String, walletVersion: Int) async throws {
    try await rejectRollback(walletID: walletID, walletVersion: walletVersion)
    try await versionStore.storeLastSeenWalletVersion(walletVersion, walletID: walletID)
  }

  public func rejectRollback(walletID: String, walletVersion: Int) async throws {
    if let lastSeen = try await versionStore.lastSeenWalletVersion(walletID: walletID),
      walletVersion < lastSeen
    {
      throw WalletCreateUnlockError.rollbackDetected
    }
  }
}

public actor KeychainWalletVersionStore: WalletVersionStore {
  private let service: String

  public init(service: String = "PRFWallet.last_seen_wallet_version") {
    self.service = service
  }

  public func lastSeenWalletVersion(walletID: String) async throws -> Int? {
    var query = baseQuery(walletID: walletID)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess,
      let data = item as? Data,
      let text = String(data: data, encoding: .utf8),
      let version = Int(text)
    else {
      throw WalletCreateUnlockError.keychainFailed(status)
    }
    return version
  }

  public func storeLastSeenWalletVersion(_ version: Int, walletID: String) async throws {
    let data = Data(String(version).utf8)
    let query = baseQuery(walletID: walletID)
    let attributes: [String: Any] = [kSecValueData as String: data]
    let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    if status == errSecSuccess { return }
    if status != errSecItemNotFound {
      throw WalletCreateUnlockError.keychainFailed(status)
    }
    var add = query
    add[kSecValueData as String] = data
    add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let addStatus = SecItemAdd(add as CFDictionary, nil)
    guard addStatus == errSecSuccess else {
      throw WalletCreateUnlockError.keychainFailed(addStatus)
    }
  }

  private func baseQuery(walletID: String) -> [String: Any] {
    var query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: walletID,
    ]
    if #available(macOS 10.15, iOS 13.0, *) {
      query[kSecUseDataProtectionKeychain as String] = true
    }
    return query
  }
}
