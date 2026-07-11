import Foundation

@available(macOS 11.0, iOS 14.0, *)
extension PRFWalletCreateUnlockService {
  func encryptedRequest(
    walletID: String,
    walletVersion: Int,
    credentialID: String,
    assertionPRFInput: Data,
    plaintext: Data,
    dekID: String,
    blobVersion: Int,
    wrappingVersion: Int
  ) async throws -> WalletCompleteRequest {
    let walletDEK = try randomSource.randomData(byteCount: WalletCrypto.keyBytes)
    let blobNonce = try randomSource.randomData(byteCount: WalletCrypto.nonceBytes)
    let wrapNonce = try randomSource.randomData(byteCount: WalletCrypto.nonceBytes)
    let walletAAD = WalletCrypto.walletBlobAAD(
      rpID: rpID,
      userID: userID,
      walletID: walletID,
      walletVersion: walletVersion,
      blobVersion: blobVersion,
      dekID: dekID
    )
    let encryptedBlob = try WalletCrypto.encryptWithRawKey(
      key: walletDEK,
      nonce: blobNonce,
      plaintext: plaintext,
      aad: walletAAD
    )
    let prfInput = assertionPRFInput
    let kdfInfo = WalletCrypto.kdfInfo(
      rpID: rpID,
      userID: userID,
      walletID: walletID,
      credentialID: credentialID,
      wrappingVersion: wrappingVersion
    )
    let kek = try await passkeys.deriveLocalKey(
      for: PasskeyPRFRequest(credentialID: credentialID, input: prfInput),
      parameters: PRFKeyDerivationParameters(
        salt: WalletCrypto.hkdfSalt(rpID: rpID, userID: userID, walletID: walletID),
        info: Data(kdfInfo.utf8)
      )
    )
    let prfInputHash = WalletBase64URL.encode(WalletCrypto.sha256(prfInput))
    let kdfInfoHash = WalletBase64URL.encode(WalletCrypto.sha256(Data(kdfInfo.utf8)))
    let wrappingAAD = WalletCrypto.dekWrappingAAD(
      rpID: rpID,
      userID: userID,
      walletID: walletID,
      credentialID: credentialID,
      prfInputHash: prfInputHash,
      wrappingVersion: wrappingVersion,
      kdfInfoHash: kdfInfoHash,
      dekID: dekID
    )
    let wrappedDEK = try kek.seal(
      walletDEK,
      nonce: wrapNonce,
      authenticatedData: Data(wrappingAAD.utf8)
    )
    return WalletCompleteRequest(
      walletVersion: walletVersion,
      blobVersion: blobVersion,
      dekID: dekID,
      aeadAlg: "AES-GCM-256",
      encryptedWalletBlob: WalletBase64URL.encode(encryptedBlob),
      encryptedBlobNonce: WalletBase64URL.encode(blobNonce),
      encryptedBlobAad: WalletCrypto.aadHash(walletAAD),
      keyWrapping: WalletKeyWrapping(
        credentialID: credentialID,
        prfInput: WalletBase64URL.encode(prfInput),
        kdfAlg: "HKDF-SHA256",
        kdfInfo: kdfInfo,
        wrappingAlg: "AES-GCM-256",
        wrappingVersion: wrappingVersion,
        wrappedDEK: WalletBase64URL.encode(wrappedDEK),
        wrappedDEKNonce: WalletBase64URL.encode(wrapNonce),
        wrappedDEKAad: WalletCrypto.aadHash(wrappingAAD)
      )
    )
  }

  func decrypt(
    walletID: String,
    ciphertext: WalletCompleteRequest,
    keyWrapping: WalletKeyWrapping
  ) async throws -> Data {
    let kdfInfo = keyWrapping.kdfInfo
    let prfInput = try WalletBase64URL.decode(keyWrapping.prfInput)
    let kek = try await passkeys.deriveLocalKey(
      for: PasskeyPRFRequest(
        credentialID: keyWrapping.credentialID,
        input: prfInput
      ),
      parameters: PRFKeyDerivationParameters(
        salt: WalletCrypto.hkdfSalt(rpID: rpID, userID: userID, walletID: walletID),
        info: Data(kdfInfo.utf8)
      )
    )
    let wrappedDEK = try WalletBase64URL.decode(keyWrapping.wrappedDEK)
    guard wrappedDEK.count == WalletCrypto.keyBytes + WalletCrypto.tagBytes else {
      throw WalletCreateUnlockError.invalidCiphertextLength
    }
    let wrappingAAD = wrappingAADFor(
      walletID: walletID,
      ciphertext: ciphertext,
      keyWrapping: keyWrapping,
      prfInput: prfInput
    )
    guard WalletCrypto.aadHash(wrappingAAD) == keyWrapping.wrappedDEKAad else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    let walletDEK = try kek.open(
      wrappedDEK,
      nonce: try WalletBase64URL.decode(keyWrapping.wrappedDEKNonce),
      authenticatedData: Data(wrappingAAD.utf8)
    )
    let walletAAD = WalletCrypto.walletBlobAAD(
      rpID: rpID,
      userID: userID,
      walletID: walletID,
      walletVersion: ciphertext.walletVersion,
      blobVersion: ciphertext.blobVersion,
      dekID: ciphertext.dekID
    )
    guard WalletCrypto.aadHash(walletAAD) == ciphertext.encryptedBlobAad else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    return try WalletCrypto.decryptWithRawKey(
      key: walletDEK,
      nonce: try WalletBase64URL.decode(ciphertext.encryptedBlobNonce),
      ciphertext: try WalletBase64URL.decode(ciphertext.encryptedWalletBlob),
      aad: walletAAD
    )
  }

  private func wrappingAADFor(
    walletID: String,
    ciphertext: WalletCompleteRequest,
    keyWrapping: WalletKeyWrapping,
    prfInput: Data
  ) -> String {
    WalletCrypto.dekWrappingAAD(
      rpID: rpID,
      userID: userID,
      walletID: walletID,
      credentialID: keyWrapping.credentialID,
      prfInputHash: WalletBase64URL.encode(WalletCrypto.sha256(prfInput)),
      wrappingVersion: keyWrapping.wrappingVersion,
      kdfInfoHash: WalletBase64URL.encode(WalletCrypto.sha256(Data(keyWrapping.kdfInfo.utf8))),
      dekID: ciphertext.dekID
    )
  }
}
