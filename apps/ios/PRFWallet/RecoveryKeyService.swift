import CryptoKit
import Foundation
import Security

public enum RecoveryCryptoError: Error, Equatable, Sendable {
  case invalidRecoveryKeyLength
  case invalidNonceLength
  case invalidCiphertextLength
  case authenticationFailed
}

public protocol RecoveryRandomSource: Sendable {
  func randomData(byteCount: Int) throws -> Data
}

public struct SystemRecoveryRandomSource: RecoveryRandomSource {
  public init() {}

  public func randomData(byteCount: Int) throws -> Data {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
    guard status == errSecSuccess else { throw WalletCreateUnlockError.cryptoFailed }
    return Data(bytes)
  }
}

public struct RecoveryKey: Sendable, Equatable {
  public let rawBytes: Data

  public init(rawBytes: Data) {
    self.rawBytes = rawBytes
  }

  @available(macOS 10.15, iOS 13.0, *)
  public var displayCode: String {
    let encoded = WalletBase64URL.encode(rawBytes)
    let checksum = WalletBase64URL.encode(Data(SHA256.hash(data: rawBytes)).prefix(4))
    return "REC1-\(encoded)-\(checksum)"
  }
}

public struct RecoveryWrappingContext: Sendable, Equatable {
  public let rpID: String
  public let userID: String
  public let walletID: String
  public let walletVersion: Int
  public let dekID: String
  public let recoveryKeyID: String
  public let wrappingVersion: Int

  public init(
    rpID: String,
    userID: String,
    walletID: String,
    walletVersion: Int,
    dekID: String,
    recoveryKeyID: String,
    wrappingVersion: Int
  ) {
    self.rpID = rpID
    self.userID = userID
    self.walletID = walletID
    self.walletVersion = walletVersion
    self.dekID = dekID
    self.recoveryKeyID = recoveryKeyID
    self.wrappingVersion = wrappingVersion
  }
}

public struct RecoveryWrapping: Sendable, Equatable {
  public let recoveryKeyID: String
  public let recoveryMethodType: String
  public let walletVersion: Int
  public let dekID: String
  public let kdfAlg: String
  public let kdfSalt: String
  public let kdfInfo: String
  public let wrappingAlg: String
  public let wrappingVersion: Int
  public let wrappedDEK: String
  public let wrappedDEKNonce: String
  public let wrappedDEKAad: String

  public func serverPayloadData() throws -> Data {
    try WalletServerPayloadEncoder.encodeJSONObject([
      "recoveryKeyId": recoveryKeyID,
      "recoveryMethodType": recoveryMethodType,
      "walletVersion": walletVersion,
      "dekId": dekID,
      "kdfAlg": kdfAlg,
      "kdfSalt": kdfSalt,
      "kdfInfo": kdfInfo,
      "wrappingAlg": wrappingAlg,
      "wrappingVersion": wrappingVersion,
      "wrappedDEK": wrappedDEK,
      "wrappedDEKNonce": wrappedDEKNonce,
      "wrappedDEKAad": wrappedDEKAad,
    ])
  }
}

@available(macOS 11.0, iOS 14.0, *)
public struct RecoveryKeyService: Sendable {
  private let randomSource: RecoveryRandomSource

  public init(randomSource: RecoveryRandomSource = SystemRecoveryRandomSource()) {
    self.randomSource = randomSource
  }

  public func generateRecoveryKey() throws -> RecoveryKey {
    let rawBytes = try randomSource.randomData(byteCount: WalletCrypto.keyBytes)
    guard rawBytes.count == WalletCrypto.keyBytes else {
      throw RecoveryCryptoError.invalidRecoveryKeyLength
    }
    return RecoveryKey(rawBytes: rawBytes)
  }

  public func wrap(
    walletDEK: Data,
    key: RecoveryKey,
    context: RecoveryWrappingContext
  ) throws -> RecoveryWrapping {
    try validate(key: key)
    guard walletDEK.count == WalletCrypto.keyBytes else {
      throw WalletCreateUnlockError.invalidKeyLength
    }
    let nonce = try randomSource.randomData(byteCount: WalletCrypto.nonceBytes)
    guard nonce.count == WalletCrypto.nonceBytes else { throw RecoveryCryptoError.invalidNonceLength }
    let material = recoveryKek(key: key, context: context)
    let aad = recoveryWrappingAAD(
      context: context,
      kdfSaltHash: material.salt,
      kdfInfoHash: material.infoHash
    )
    let wrapped = try material.key.seal(
      walletDEK,
      nonce: nonce,
      authenticatedData: Data(aad.canonical.utf8)
    )
    return RecoveryWrapping(
      recoveryKeyID: context.recoveryKeyID,
      recoveryMethodType: "random_code",
      walletVersion: context.walletVersion,
      dekID: context.dekID,
      kdfAlg: "HKDF-SHA256",
      kdfSalt: WalletBase64URL.encode(material.salt),
      kdfInfo: material.info,
      wrappingAlg: "AES-GCM-256",
      wrappingVersion: context.wrappingVersion,
      wrappedDEK: WalletBase64URL.encode(wrapped),
      wrappedDEKNonce: WalletBase64URL.encode(nonce),
      wrappedDEKAad: WalletBase64URL.encode(aad.hash)
    )
  }

  public func unwrap(
    wrapping: RecoveryWrapping,
    key: RecoveryKey,
    context: RecoveryWrappingContext
  ) throws -> Data {
    try validate(key: key)
    let material = recoveryKek(key: key, context: context)
    let aad = recoveryWrappingAAD(
      context: context,
      kdfSaltHash: material.salt,
      kdfInfoHash: material.infoHash
    )
    guard wrapping.wrappedDEKAad == WalletBase64URL.encode(aad.hash) else {
      throw RecoveryCryptoError.authenticationFailed
    }
    let ciphertext = try WalletBase64URL.decode(wrapping.wrappedDEK)
    guard ciphertext.count >= WalletCrypto.tagBytes else {
      throw RecoveryCryptoError.invalidCiphertextLength
    }
    do {
      return try material.key.open(
        ciphertext,
        nonce: try WalletBase64URL.decode(wrapping.wrappedDEKNonce),
        authenticatedData: Data(aad.canonical.utf8)
      )
    } catch {
      throw RecoveryCryptoError.authenticationFailed
    }
  }

  private func validate(key: RecoveryKey) throws {
    guard key.rawBytes.count == WalletCrypto.keyBytes else {
      throw RecoveryCryptoError.invalidRecoveryKeyLength
    }
  }
}

@available(macOS 11.0, iOS 14.0, *)
private struct RecoveryKekMaterial {
  let key: LocalDerivedKey
  let salt: Data
  let info: String
  let infoHash: Data
}

private struct RecoveryAad {
  let canonical: String
  let hash: Data
}

@available(macOS 11.0, iOS 14.0, *)
private func recoveryKek(key: RecoveryKey, context: RecoveryWrappingContext) -> RecoveryKekMaterial {
  let salt = WalletCrypto.sha256(
    Data("wallet-recovery-kek-salt:v1\(context.rpID)\(context.userID)\(context.walletID)".utf8))
  let info =
    "wallet-recovery:v1:\(context.rpID):\(context.userID):\(context.walletID):\(context.wrappingVersion)"
  let derived = HKDF<SHA256>.deriveKey(
    inputKeyMaterial: SymmetricKey(data: key.rawBytes),
    salt: salt,
    info: Data(info.utf8),
    outputByteCount: WalletCrypto.keyBytes
  )
  return RecoveryKekMaterial(
    key: LocalDerivedKey(key: derived),
    salt: salt,
    info: info,
    infoHash: WalletCrypto.sha256(Data(info.utf8))
  )
}

@available(macOS 10.15, iOS 13.0, *)
private func recoveryWrappingAAD(
  context: RecoveryWrappingContext,
  kdfSaltHash: Data,
  kdfInfoHash: Data
) -> RecoveryAad {
  let canonical =
    #"{"dek_id":"\#(context.dekID)","kdf_alg":"HKDF-SHA256","kdf_info_hash":"\#(WalletBase64URL.encode(kdfInfoHash))","kdf_salt_hash":"\#(WalletBase64URL.encode(kdfSaltHash))","purpose":"wallet-recovery-dek-wrap","recovery_key_id":"\#(context.recoveryKeyID)","recovery_method_type":"random_code","rp_id":"\#(context.rpID)","user_id":"\#(context.userID)","wallet_id":"\#(context.walletID)","wallet_version":\#(context.walletVersion),"wrapping_alg":"AES-GCM-256","wrapping_version":\#(context.wrappingVersion)}"#
  return RecoveryAad(canonical: canonical, hash: Data(SHA256.hash(data: Data(canonical.utf8))))
}
