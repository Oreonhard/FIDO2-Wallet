import Foundation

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
