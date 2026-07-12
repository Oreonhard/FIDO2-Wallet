import Foundation

@available(macOS 11.0, iOS 14.0, *)
public struct PRFWalletCreateUnlockService<Provider: PasskeyWalletProvider>: Sendable {
  let client: WalletInitClient
  let passkeys: Provider
  let persistence: WalletEncryptedPersistence
  let versionStore: WalletVersionStore
  let randomSource: WalletRandomSource
  let rpID: String
  let userID: String

  public init(
    client: WalletInitClient,
    passkeys: Provider,
    persistence: WalletEncryptedPersistence,
    versionStore: WalletVersionStore,
    randomSource: WalletRandomSource = SystemWalletRandomSource(),
    rpID: String = "wallet.example.com",
    userID: String = "user_vector_01"
  ) {
    self.client = client
    self.passkeys = passkeys
    self.persistence = persistence
    self.versionStore = versionStore
    self.randomSource = randomSource
    self.rpID = rpID
    self.userID = userID
  }

  public func createWallet(
    deviceName: String,
    plaintext: Data,
    dekID: String,
    blobVersion: Int = 1,
    wrappingVersion: Int = 1
  ) async throws -> WalletCreateResult {
    let initResponse = try await client.initializeWallet(WalletInitRequest(deviceName: deviceName))
    let registration = try await passkeys.register(
      optionsJSON: initResponse.registrationOptionsJSON)
    let registrationPayload = try ServerVerifyPayloadBuilder().build(
      from: registration.credentialJSON,
      ceremony: .registration
    )
    let verifiedRegistration = try await client.verifyRegistration(
      walletID: initResponse.walletID,
      deviceName: deviceName,
      registrationPayload: registrationPayload,
      clientObservedPRFEnabled: registration.clientObservedPRFEnabled
    )
    guard verifiedRegistration.credentialID == registration.credentialID else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    let options = try await client.prfSelfTestOptions(walletID: initResponse.walletID)
    let assertion = try await passkeys.assertPRF(options: options)
    guard assertion.credentialID == registration.credentialID,
      options.prfInputsByCredential[assertion.credentialID]
        == WalletBase64URL.encode(assertion.prfInput)
    else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    let assertionPayload = try ServerVerifyPayloadBuilder().build(
      from: assertion.assertionJSON,
      ceremony: .assertion
    )
    try await client.verifyPRFSelfTest(
      walletID: initResponse.walletID,
      credentialID: assertion.credentialID,
      assertionPayload: assertionPayload
    )

    let completeRequest = try await encryptedRequest(
      walletID: initResponse.walletID,
      walletVersion: initResponse.walletVersion,
      credentialID: assertion.credentialID,
      assertionPRFInput: assertion.prfInput,
      assertionPRFOutput: assertion.localPRFOutput,
      plaintext: plaintext,
      dekID: dekID,
      blobVersion: blobVersion,
      wrappingVersion: wrappingVersion
    )
    _ = try completeRequest.serverPayloadData()
    _ = try await client.completeWallet(walletID: initResponse.walletID, request: completeRequest)
    let record = WalletEncryptedRecord(walletID: initResponse.walletID, ciphertext: completeRequest)
    try await persistence.save(record)
    try await WalletRollbackGuard(versionStore: versionStore).validate(
      walletID: initResponse.walletID,
      walletVersion: completeRequest.walletVersion
    )
    return WalletCreateResult(walletID: initResponse.walletID, encryptedRecord: record)
  }

  public func unlockWallet(walletID: String) async throws -> WalletUnlockResult {
    _ = try await persistence.load(walletID: walletID)
    let options = try await client.unlockOptions(walletID: walletID)
    let assertion = try await passkeys.assertPRF(options: options)
    guard
      options.prfInputsByCredential[assertion.credentialID]
        == WalletBase64URL.encode(assertion.prfInput)
    else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    let assertionPayload = try ServerVerifyPayloadBuilder().build(
      from: assertion.assertionJSON,
      ceremony: .assertion
    )
    let unlocked = try await client.verifyUnlock(
      walletID: walletID,
      credentialID: assertion.credentialID,
      assertionPayload: assertionPayload
    )
    let rollbackGuard = WalletRollbackGuard(versionStore: versionStore)
    try await rollbackGuard.rejectRollback(
      walletID: walletID,
      walletVersion: unlocked.ciphertext.walletVersion
    )
    let plaintext = try await decrypt(
      walletID: walletID,
      ciphertext: unlocked.ciphertext,
      keyWrapping: unlocked.keyWrapping,
      assertionPRFOutput: assertion.localPRFOutput
    )
    try await rollbackGuard.validate(
      walletID: walletID,
      walletVersion: unlocked.ciphertext.walletVersion
    )
    return WalletUnlockResult(walletID: walletID, plaintext: plaintext)
  }

}
