import CryptoKit
import Foundation

public enum DekRotationError: Error, Equatable, Sendable {
  case noActiveCredentialWrappings
}

public struct WalletRotationIdentity: Sendable, Equatable {
  public let rpID: String
  public let userID: String
  public let walletID: String

  public init(rpID: String, userID: String, walletID: String) {
    self.rpID = rpID
    self.userID = userID
    self.walletID = walletID
  }
}

public enum CredentialRotationInput: Sendable, Equatable {
  case active(credentialID: String, prfInput: Data, localPRFOutput: Data, wrappingVersion: Int)
  case revoked(credentialID: String)
}

public struct RecoveryRotationInput: Sendable, Equatable {
  public let recoveryKeyID: String
  public let key: RecoveryKey
  public let wrappingVersion: Int

  public init(recoveryKeyID: String, key: RecoveryKey, wrappingVersion: Int) {
    self.recoveryKeyID = recoveryKeyID
    self.key = key
    self.wrappingVersion = wrappingVersion
  }
}

public struct DekRotationRequest: Sendable, Equatable {
  public let identity: WalletRotationIdentity
  public let currentWalletVersion: Int
  public let nextBlobVersion: Int
  public let nextDekID: String
  public let plaintext: Data
  public let credentialInputs: [CredentialRotationInput]
  public let activeRecoveries: [RecoveryRotationInput]

  public init(
    identity: WalletRotationIdentity,
    currentWalletVersion: Int,
    nextBlobVersion: Int,
    nextDekID: String,
    plaintext: Data,
    credentialInputs: [CredentialRotationInput],
    activeRecoveries: [RecoveryRotationInput]
  ) {
    self.identity = identity
    self.currentWalletVersion = currentWalletVersion
    self.nextBlobVersion = nextBlobVersion
    self.nextDekID = nextDekID
    self.plaintext = plaintext
    self.credentialInputs = credentialInputs
    self.activeRecoveries = activeRecoveries
  }
}

public struct WalletRotationCompleteRequest: Sendable, Equatable {
  public let expectedWalletVersion: Int
  public let walletVersion: Int
  public let blobVersion: Int
  public let dekID: String
  public let aeadAlg: String
  public let encryptedWalletBlob: String
  public let encryptedBlobNonce: String
  public let encryptedBlobAad: String
  public let activeKeyWrappings: [WalletKeyWrapping]
  public let activeRecoveryWrappings: [RecoveryWrapping]

  public func serverPayloadData() throws -> Data {
    try WalletServerPayloadEncoder.encodeJSONObject([
      "expectedWalletVersion": expectedWalletVersion,
      "walletVersion": walletVersion,
      "blobVersion": blobVersion,
      "dekId": dekID,
      "aeadAlg": aeadAlg,
      "encryptedWalletBlob": encryptedWalletBlob,
      "encryptedBlobNonce": encryptedBlobNonce,
      "encryptedBlobAad": encryptedBlobAad,
      "activeKeyWrappings": activeKeyWrappings.map(keyWrappingPayload),
      "activeRecoveryWrappings": activeRecoveryWrappings.map(recoveryWrappingPayload),
    ])
  }
}

typealias DekRotationSensitiveBufferFactory = @Sendable (Data, DekRotationSensitiveMaterial) -> SensitiveBuffer

@available(macOS 11.0, iOS 14.0, *)
public struct DekRotationService: Sendable {
  private let randomSource: WalletRandomSource
  private let makeSensitiveBuffer: DekRotationSensitiveBufferFactory

  public init(randomSource: WalletRandomSource = SystemWalletRandomSource()) {
    self.randomSource = randomSource
    makeSensitiveBuffer = { data, _ in SensitiveBuffer(data) }
  }

  init(
    randomSource: WalletRandomSource = SystemWalletRandomSource(),
    sensitiveBufferFactory: @escaping DekRotationSensitiveBufferFactory
  ) {
    self.randomSource = randomSource
    makeSensitiveBuffer = sensitiveBufferFactory
  }

  public func rotate(_ request: DekRotationRequest) throws -> WalletRotationCompleteRequest {
    let activeCredentials = request.credentialInputs.compactMap(activeCredential)
    guard !activeCredentials.isEmpty else {
      throw DekRotationError.noActiveCredentialWrappings
    }
    let nextWalletVersion = request.currentWalletVersion + 1
    let walletDEK = makeSensitiveBuffer(try randomSource.randomData(byteCount: WalletCrypto.keyBytes), .walletDEK)
    defer { walletDEK.zeroize() }
    guard walletDEK.length == WalletCrypto.keyBytes else {
      throw WalletCreateUnlockError.invalidKeyLength
    }
    let blobNonce = makeSensitiveBuffer(try randomSource.randomData(byteCount: WalletCrypto.nonceBytes), .blobNonce)
    defer { blobNonce.zeroize() }
    let walletAAD = WalletCrypto.walletBlobAAD(
      rpID: request.identity.rpID,
      userID: request.identity.userID,
      walletID: request.identity.walletID,
      walletVersion: nextWalletVersion,
      blobVersion: request.nextBlobVersion,
      dekID: request.nextDekID
    )
    let encryptedBlob = try encryptWalletBlob(
      walletDEK: walletDEK,
      nonce: blobNonce,
      plaintext: request.plaintext,
      aad: walletAAD
    )
    let keyWrappings = try activeCredentials.map {
      try wrapCredentialDEK($0, walletDEK: walletDEK, request: request)
    }
    let recoveryWrappings = try request.activeRecoveries.map {
      try wrapRecoveryDEK($0, walletDEK: walletDEK, request: request)
    }
    return WalletRotationCompleteRequest(
      expectedWalletVersion: request.currentWalletVersion,
      walletVersion: nextWalletVersion,
      blobVersion: request.nextBlobVersion,
      dekID: request.nextDekID,
      aeadAlg: "AES-GCM-256",
      encryptedWalletBlob: WalletBase64URL.encode(encryptedBlob),
      encryptedBlobNonce: base64Encode(blobNonce),
      encryptedBlobAad: WalletCrypto.aadHash(walletAAD),
      activeKeyWrappings: keyWrappings,
      activeRecoveryWrappings: recoveryWrappings
    )
  }

  private func activeCredential(_ input: CredentialRotationInput) -> ActiveCredentialRotationInput? {
    switch input {
    case .active(let credentialID, let prfInput, let localPRFOutput, let wrappingVersion):
      ActiveCredentialRotationInput(credentialID: credentialID, prfInput: prfInput, localPRFOutput: localPRFOutput, wrappingVersion: wrappingVersion)
    case .revoked:
      nil
    }
  }

  private func wrapCredentialDEK(
    _ input: ActiveCredentialRotationInput,
    walletDEK: SensitiveBuffer,
    request: DekRotationRequest
  ) throws -> WalletKeyWrapping {
    let prfOutput = makeSensitiveBuffer(input.localPRFOutput, .credentialPRFOutput(credentialID: input.credentialID))
    defer { prfOutput.zeroize() }
    let kdfInfo = WalletCrypto.kdfInfo(
      rpID: request.identity.rpID,
      userID: request.identity.userID,
      walletID: request.identity.walletID,
      credentialID: input.credentialID,
      wrappingVersion: input.wrappingVersion
    )
    let kek = try deriveCredentialKEK(
      prfOutput: prfOutput,
      request: request,
      kdfInfo: kdfInfo
    )
    let prfInputHash = WalletBase64URL.encode(WalletCrypto.sha256(input.prfInput))
    let kdfInfoHash = WalletBase64URL.encode(WalletCrypto.sha256(Data(kdfInfo.utf8)))
    let aad = WalletCrypto.dekWrappingAAD(
      rpID: request.identity.rpID,
      userID: request.identity.userID,
      walletID: request.identity.walletID,
      credentialID: input.credentialID,
      prfInputHash: prfInputHash,
      wrappingVersion: input.wrappingVersion,
      kdfInfoHash: kdfInfoHash,
      dekID: request.nextDekID
    )
    let nonce = makeSensitiveBuffer(
      try randomSource.randomData(byteCount: WalletCrypto.nonceBytes),
      .credentialWrappingNonce(credentialID: input.credentialID)
    )
    defer { nonce.zeroize() }
    let wrappedDEK = try sealWalletDEK(walletDEK, using: kek, nonce: nonce, aad: aad)
    return WalletKeyWrapping(
      credentialID: input.credentialID,
      prfInput: WalletBase64URL.encode(input.prfInput),
      kdfAlg: "HKDF-SHA256",
      kdfInfo: kdfInfo,
      wrappingAlg: "AES-GCM-256",
      wrappingVersion: input.wrappingVersion,
      wrappedDEK: WalletBase64URL.encode(wrappedDEK),
      wrappedDEKNonce: base64Encode(nonce),
      wrappedDEKAad: WalletCrypto.aadHash(aad)
    )
  }

  private func wrapRecoveryDEK(
    _ input: RecoveryRotationInput,
    walletDEK: SensitiveBuffer,
    request: DekRotationRequest
  ) throws -> RecoveryWrapping {
    try withZeroizedDataCopy(walletDEK) { walletDEKData in
      try RecoveryKeyService(randomSource: RecoveryRandomAdapter(randomSource)).wrap(
        walletDEK: walletDEKData,
        key: input.key,
        context: RecoveryWrappingContext(
          rpID: request.identity.rpID, userID: request.identity.userID,
          walletID: request.identity.walletID,
          walletVersion: request.currentWalletVersion + 1,
          dekID: request.nextDekID, recoveryKeyID: input.recoveryKeyID,
          wrappingVersion: input.wrappingVersion
        )
      )
    }
  }
}

@available(macOS 11.0, iOS 14.0, *)
private func encryptWalletBlob(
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
private func deriveCredentialKEK(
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
private func sealWalletDEK(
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

private func base64Encode(_ buffer: SensitiveBuffer) -> String {
  buffer.withUnsafeBytes { bytes in
    var data = Data(bytes)
    defer { data.resetBytes(in: 0..<data.count) }
    return WalletBase64URL.encode(data)
  }
}

private func withZeroizedDataCopy<Result>(
  _ buffer: SensitiveBuffer,
  _ body: (inout Data) throws -> Result
) rethrows -> Result {
  try buffer.withUnsafeBytes { bytes in
    var data = Data(bytes)
    defer { data.resetBytes(in: 0..<data.count) }
    return try body(&data)
  }
}

private struct ActiveCredentialRotationInput {
  let credentialID: String
  let prfInput: Data
  let localPRFOutput: Data
  let wrappingVersion: Int
}

private struct RecoveryRandomAdapter: RecoveryRandomSource {
  private let randomSource: WalletRandomSource

  init(_ randomSource: WalletRandomSource) {
    self.randomSource = randomSource
  }

  func randomData(byteCount: Int) throws -> Data {
    try randomSource.randomData(byteCount: byteCount)
  }
}

private func keyWrappingPayload(_ wrapping: WalletKeyWrapping) -> [String: Any] {
  [
    "credentialId": wrapping.credentialID, "prfInput": wrapping.prfInput,
    "kdfAlg": wrapping.kdfAlg, "kdfInfo": wrapping.kdfInfo,
    "wrappingAlg": wrapping.wrappingAlg, "wrappingVersion": wrapping.wrappingVersion,
    "wrappedDEK": wrapping.wrappedDEK, "wrappedDEKNonce": wrapping.wrappedDEKNonce, "wrappedDEKAad": wrapping.wrappedDEKAad,
  ]
}

private func recoveryWrappingPayload(_ wrapping: RecoveryWrapping) -> [String: Any] {
  [
    "recoveryKeyId": wrapping.recoveryKeyID, "recoveryMethodType": wrapping.recoveryMethodType,
    "walletVersion": wrapping.walletVersion, "dekId": wrapping.dekID,
    "kdfAlg": wrapping.kdfAlg, "kdfSalt": wrapping.kdfSalt, "kdfInfo": wrapping.kdfInfo,
    "wrappingAlg": wrapping.wrappingAlg, "wrappingVersion": wrapping.wrappingVersion,
    "wrappedDEK": wrapping.wrappedDEK, "wrappedDEKNonce": wrapping.wrappedDEKNonce, "wrappedDEKAad": wrapping.wrappedDEKAad,
  ]
}
