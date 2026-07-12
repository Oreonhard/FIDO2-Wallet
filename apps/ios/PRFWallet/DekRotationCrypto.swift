import CryptoKit
import Foundation

@available(macOS 11.0, iOS 14.0, *)
func encryptWalletBlob(
  walletDEK: SensitiveBuffer,
  nonce: SensitiveBuffer,
  plaintext: Data,
  aad: String
) throws -> Data {
  guard walletDEK.length == WalletCrypto.keyBytes else {
    throw WalletCreateUnlockError.invalidKeyLength
  }
  guard nonce.length == WalletCrypto.nonceBytes else {
    throw WalletCreateUnlockError.invalidRandomLength
  }
  return try walletDEK.withUnsafeBytes { keyBytes in
    try nonce.withUnsafeBytes { nonceBytes in
      let sealed = try AES.GCM.seal(
        plaintext,
        using: SymmetricKey(data: keyBytes),
        nonce: AES.GCM.Nonce(data: nonceBytes),
        authenticating: [UInt8](aad.utf8)
      )
      guard let combined = sealed.combined else {
        throw WalletCreateUnlockError.cryptoFailed
      }
      return Data(combined.dropFirst(WalletCrypto.nonceBytes))
    }
  }
}

@available(macOS 11.0, iOS 14.0, *)
func deriveCredentialKEK(
  prfOutput: SensitiveBuffer,
  request: DekRotationRequest,
  kdfInfo: String
) throws -> SymmetricKey {
  guard prfOutput.length == WalletCrypto.keyBytes else {
    throw PasskeyPRFProviderError.invalidDerivationParameters
  }
  let salt = WalletCrypto.hkdfSalt(
    rpID: request.identity.rpID,
    userID: request.identity.userID,
    walletID: request.identity.walletID
  )
  let info = [UInt8](kdfInfo.utf8)
  return prfOutput.withUnsafeBytes { prfBytes in
    HKDF<SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: prfBytes),
      salt: salt,
      info: info,
      outputByteCount: WalletCrypto.keyBytes
    )
  }
}

@available(macOS 11.0, iOS 14.0, *)
func sealWalletDEK(
  _ walletDEK: SensitiveBuffer,
  using key: SymmetricKey,
  nonce: SensitiveBuffer,
  aad: String
) throws -> Data {
  guard nonce.length == WalletCrypto.nonceBytes else {
    throw WalletCreateUnlockError.invalidRandomLength
  }
  return try walletDEK.withUnsafeBytes { walletDEKBytes in
    try nonce.withUnsafeBytes { nonceBytes in
      let sealed = try AES.GCM.seal(
        walletDEKBytes,
        using: key,
        nonce: AES.GCM.Nonce(data: nonceBytes),
        authenticating: [UInt8](aad.utf8)
      )
      guard let combined = sealed.combined else {
        throw WalletCreateUnlockError.cryptoFailed
      }
      return Data(combined.dropFirst(WalletCrypto.nonceBytes))
    }
  }
}

func base64Encode(_ buffer: SensitiveBuffer) -> String {
  buffer.withUnsafeBytes { bytes in
    var data = Data(bytes)
    defer { data.resetBytes(in: 0..<data.count) }
    return WalletBase64URL.encode(data)
  }
}

func withZeroizedDataCopy<Result>(
  _ buffer: SensitiveBuffer,
  _ body: (inout Data) throws -> Result
) rethrows -> Result {
  try buffer.withUnsafeBytes { bytes in
    var data = Data(bytes)
    defer { data.resetBytes(in: 0..<data.count) }
    return try body(&data)
  }
}

struct ActiveCredentialRotationInput {
  let credentialID: String
  let prfInput: Data
  let localPRFOutput: Data
  let wrappingVersion: Int
}

struct RecoveryRandomAdapter: RecoveryRandomSource {
  private let randomSource: WalletRandomSource

  init(_ randomSource: WalletRandomSource) {
    self.randomSource = randomSource
  }

  func randomData(byteCount: Int) throws -> Data {
    try randomSource.randomData(byteCount: byteCount)
  }
}
