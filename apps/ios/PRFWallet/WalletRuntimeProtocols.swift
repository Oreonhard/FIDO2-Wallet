import Foundation
import Security

public protocol WalletInitClient: Sendable {
  func initializeWallet(_ request: WalletInitRequest) async throws -> WalletInitResponse
  func verifyRegistration(
    walletID: String,
    deviceName: String,
    registrationPayload: Data,
    clientObservedPRFEnabled: Bool
  ) async throws -> WalletRegistrationVerifyResponse
  func prfSelfTestOptions(walletID: String) async throws -> WalletPRFOptions
  func verifyPRFSelfTest(walletID: String, credentialID: String, assertionPayload: Data)
    async throws
  func completeWallet(walletID: String, request: WalletCompleteRequest) async throws
    -> WalletCompleteResponse
  func unlockOptions(walletID: String) async throws -> WalletPRFOptions
  func verifyUnlock(walletID: String, credentialID: String, assertionPayload: Data) async throws
    -> WalletUnlockResponse
}

public protocol WalletEncryptedPersistence: Sendable {
  func save(_ record: WalletEncryptedRecord) async throws
  func load(walletID: String) async throws -> WalletEncryptedRecord
}

public protocol WalletVersionStore: Sendable {
  func lastSeenWalletVersion(walletID: String) async throws -> Int?
  func storeLastSeenWalletVersion(_ version: Int, walletID: String) async throws
}

public protocol WalletRandomSource: Sendable {
  func randomData(byteCount: Int) throws -> Data
}

public struct SystemWalletRandomSource: WalletRandomSource {
  public init() {}

  public func randomData(byteCount: Int) throws -> Data {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
    guard status == errSecSuccess else {
      throw WalletCreateUnlockError.cryptoFailed
    }
    return Data(bytes)
  }
}

public final class DeterministicWalletRandomSource: WalletRandomSource, @unchecked Sendable {
  private let values: [Data]
  private let lock = NSLock()
  private var index = 0

  public init(walletDEK: Data, walletBlobNonce: Data, dekWrappingNonce: Data) {
    values = [walletDEK, walletBlobNonce, dekWrappingNonce]
  }

  public func randomData(byteCount: Int) throws -> Data {
    lock.lock()
    defer { lock.unlock() }
    guard index < values.count, values[index].count == byteCount else {
      throw WalletCreateUnlockError.invalidRandomLength
    }
    let value = values[index]
    index += 1
    return value
  }
}
