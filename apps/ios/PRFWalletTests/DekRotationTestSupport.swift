import Foundation
import XCTest

@testable import PRFWallet

final class SequenceWalletRandomSource: WalletRandomSource, @unchecked Sendable {
  private let values: [Data]
  private let strictByteCounts: Bool
  private let lock = NSLock()
  private var index = 0

  init(values: [Data], strictByteCounts: Bool = true) {
    self.values = values
    self.strictByteCounts = strictByteCounts
  }

  func randomData(byteCount: Int) throws -> Data {
    lock.lock()
    defer { lock.unlock() }
    guard index < values.count, !strictByteCounts || values[index].count == byteCount else {
      throw WalletCreateUnlockError.invalidRandomLength
    }
    let value = values[index]
    index += 1
    return value
  }
}

@available(macOS 11.0, iOS 14.0, *)
final class DekRotationSensitiveBufferRecorder: @unchecked Sendable {
  struct Snapshot: Equatable {
    let material: DekRotationSensitiveMaterial
    let length: Int
    let zeroized: Bool
  }

  private let lock = NSLock()
  private var records: [(DekRotationSensitiveMaterial, SensitiveBuffer)] = []

  func makeBuffer(_ data: Data, material: DekRotationSensitiveMaterial) -> SensitiveBuffer {
    let buffer = SensitiveBuffer(data)
    lock.lock()
    records.append((material, buffer))
    lock.unlock()
    return buffer
  }

  func snapshots() -> [Snapshot] {
    lock.lock()
    let currentRecords = records
    lock.unlock()
    return currentRecords.map { material, buffer in
      Snapshot(material: material, length: buffer.length, zeroized: buffer.isZeroized)
    }
  }
}

@available(macOS 11.0, iOS 14.0, *)
enum DekRotationTestSupport {
  static let rpID = "wallet.example.test"
  static let userID = "user_rotation"
  static let walletID = "wallet_rotation"
  static let oldDEK = Data(repeating: 0x10, count: 32)
  static let newDEK = Data(repeating: 0x44, count: 32)
  static let prfOutput = Data(repeating: 0x31, count: 32)
  static let prfInput = Data(repeating: 0x41, count: 32)
  static let plaintext = Data("rotation plaintext must stay local".utf8)

  static func request(
    credentials: [CredentialRotationInput],
    recoveries: [RecoveryRotationInput] = []
  ) -> DekRotationRequest {
    DekRotationRequest(
      identity: WalletRotationIdentity(rpID: rpID, userID: userID, walletID: walletID),
      currentWalletVersion: 3,
      nextBlobVersion: 2,
      nextDekID: "dek_rotated",
      plaintext: plaintext,
      credentialInputs: credentials,
      activeRecoveries: recoveries
    )
  }

  static func activeCredential(_ id: String = "cred_active") -> CredentialRotationInput {
    activeCredential(id, prfOutput: prfOutput)
  }

  static func activeCredential(
    _ id: String = "cred_active",
    prfOutput: Data
  ) -> CredentialRotationInput {
    CredentialRotationInput.active(
      credentialID: id,
      prfInput: prfInput,
      localPRFOutput: prfOutput,
      wrappingVersion: 4
    )
  }

  static func activeRecovery(_ id: String = "recovery_active") -> RecoveryRotationInput {
    RecoveryRotationInput(
      recoveryKeyID: id,
      key: RecoveryKey(rawBytes: Data(repeating: 0x55, count: 32)),
      wrappingVersion: 2
    )
  }

  static func unwrapCredentialDEK(
    _ wrapping: WalletKeyWrapping,
    request: WalletRotationCompleteRequest
  ) throws -> Data {
    let kdfInfo = wrapping.kdfInfo
    let kek = try PRFLocalKeyDerivation.derive(
      prfOutput: prfOutput,
      parameters: PRFKeyDerivationParameters(
        salt: WalletCrypto.hkdfSalt(rpID: rpID, userID: userID, walletID: walletID),
        info: Data(kdfInfo.utf8)
      )
    )
    let aad = WalletCrypto.dekWrappingAAD(
      rpID: rpID,
      userID: userID,
      walletID: walletID,
      credentialID: wrapping.credentialID,
      prfInputHash: WalletBase64URL.encode(WalletCrypto.sha256(prfInput)),
      wrappingVersion: wrapping.wrappingVersion,
      kdfInfoHash: WalletBase64URL.encode(WalletCrypto.sha256(Data(kdfInfo.utf8))),
      dekID: request.dekID
    )
    return try kek.open(
      try WalletBase64URL.decode(wrapping.wrappedDEK),
      nonce: try WalletBase64URL.decode(wrapping.wrappedDEKNonce),
      authenticatedData: Data(aad.utf8)
    )
  }
}
