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

@available(macOS 11.0, iOS 14.0, *)
public struct DekRotationService: Sendable {
  private let randomSource: WalletRandomSource

  public init(randomSource: WalletRandomSource = SystemWalletRandomSource()) {
    self.randomSource = randomSource
  }

  public func rotate(_ request: DekRotationRequest) throws -> WalletRotationCompleteRequest {
    let activeCredentials = request.credentialInputs.compactMap(activeCredential)
    guard !activeCredentials.isEmpty else {
      throw DekRotationError.noActiveCredentialWrappings
    }
    let nextWalletVersion = request.currentWalletVersion + 1
    let walletDEK = try randomSource.randomData(byteCount: WalletCrypto.keyBytes)
    guard walletDEK.count == WalletCrypto.keyBytes else {
      throw WalletCreateUnlockError.invalidKeyLength
    }
    let blobNonce = try randomSource.randomData(byteCount: WalletCrypto.nonceBytes)
    let walletAAD = WalletCrypto.walletBlobAAD(
      rpID: request.identity.rpID,
      userID: request.identity.userID,
      walletID: request.identity.walletID,
      walletVersion: nextWalletVersion,
      blobVersion: request.nextBlobVersion,
      dekID: request.nextDekID
    )
    let encryptedBlob = try WalletCrypto.encryptWithRawKey(
      key: walletDEK,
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
      encryptedBlobNonce: WalletBase64URL.encode(blobNonce),
      encryptedBlobAad: WalletCrypto.aadHash(walletAAD),
      activeKeyWrappings: keyWrappings,
      activeRecoveryWrappings: recoveryWrappings
    )
  }

  private func activeCredential(
    _ input: CredentialRotationInput
  ) -> ActiveCredentialRotationInput? {
    switch input {
    case .active(let credentialID, let prfInput, let localPRFOutput, let wrappingVersion):
      ActiveCredentialRotationInput(
        credentialID: credentialID,
        prfInput: prfInput,
        localPRFOutput: localPRFOutput,
        wrappingVersion: wrappingVersion
      )
    case .revoked:
      nil
    }
  }

  private func wrapCredentialDEK(
    _ input: ActiveCredentialRotationInput,
    walletDEK: Data,
    request: DekRotationRequest
  ) throws -> WalletKeyWrapping {
    let kdfInfo = WalletCrypto.kdfInfo(
      rpID: request.identity.rpID,
      userID: request.identity.userID,
      walletID: request.identity.walletID,
      credentialID: input.credentialID,
      wrappingVersion: input.wrappingVersion
    )
    let kek = try PRFLocalKeyDerivation.derive(
      prfOutput: input.localPRFOutput,
      parameters: PRFKeyDerivationParameters(
        salt: WalletCrypto.hkdfSalt(
          rpID: request.identity.rpID,
          userID: request.identity.userID,
          walletID: request.identity.walletID
        ),
        info: Data(kdfInfo.utf8)
      )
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
    let nonce = try randomSource.randomData(byteCount: WalletCrypto.nonceBytes)
    let wrappedDEK = try kek.seal(walletDEK, nonce: nonce, authenticatedData: Data(aad.utf8))
    return WalletKeyWrapping(
      credentialID: input.credentialID,
      prfInput: WalletBase64URL.encode(input.prfInput),
      kdfAlg: "HKDF-SHA256",
      kdfInfo: kdfInfo,
      wrappingAlg: "AES-GCM-256",
      wrappingVersion: input.wrappingVersion,
      wrappedDEK: WalletBase64URL.encode(wrappedDEK),
      wrappedDEKNonce: WalletBase64URL.encode(nonce),
      wrappedDEKAad: WalletCrypto.aadHash(aad)
    )
  }

  private func wrapRecoveryDEK(
    _ input: RecoveryRotationInput,
    walletDEK: Data,
    request: DekRotationRequest
  ) throws -> RecoveryWrapping {
    try RecoveryKeyService(randomSource: RecoveryRandomAdapter(randomSource)).wrap(
      walletDEK: walletDEK,
      key: input.key,
      context: RecoveryWrappingContext(
        rpID: request.identity.rpID,
        userID: request.identity.userID,
        walletID: request.identity.walletID,
        walletVersion: request.currentWalletVersion + 1,
        dekID: request.nextDekID,
        recoveryKeyID: input.recoveryKeyID,
        wrappingVersion: input.wrappingVersion
      )
    )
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
    "wrappedDEK": wrapping.wrappedDEK, "wrappedDEKNonce": wrapping.wrappedDEKNonce,
    "wrappedDEKAad": wrapping.wrappedDEKAad,
  ]
}

private func recoveryWrappingPayload(_ wrapping: RecoveryWrapping) -> [String: Any] {
  [
    "recoveryKeyId": wrapping.recoveryKeyID, "recoveryMethodType": wrapping.recoveryMethodType,
    "walletVersion": wrapping.walletVersion, "dekId": wrapping.dekID,
    "kdfAlg": wrapping.kdfAlg, "kdfSalt": wrapping.kdfSalt, "kdfInfo": wrapping.kdfInfo,
    "wrappingAlg": wrapping.wrappingAlg, "wrappingVersion": wrapping.wrappingVersion,
    "wrappedDEK": wrapping.wrappedDEK, "wrappedDEKNonce": wrapping.wrappedDEKNonce,
    "wrappedDEKAad": wrapping.wrappedDEKAad,
  ]
}
