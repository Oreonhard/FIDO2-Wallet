import Foundation
import XCTest

@testable import PRFWallet

final class CreateUnlockFlowTests: XCTestCase {
  func testFixtureCreatePersistsEncryptedBlobAndUnlocksPlaintext() async throws {
    let fixture = try WalletCryptoFixture.load()
    let credentialID = try fixture.string(fixture.inputs, "credential_id")
    let client = RecordingWalletInitClient(fixture: fixture)
    let persistence = MemoryWalletPersistence()
    let versionStore = MemoryWalletVersionStore()
    let provider = FixturePasskeyProvider(
      credentialID: credentialID,
      prfOutput: try fixture.data(fixture.inputs, "prf_output")
    )
    let service = PRFWalletCreateUnlockService(
      client: client,
      passkeys: provider,
      persistence: persistence,
      versionStore: versionStore,
      randomSource: DeterministicWalletRandomSource(
        walletDEK: try fixture.data(fixture.inputs, "wallet_dek"),
        walletBlobNonce: try fixture.data(fixture.inputs, "blob_nonce"),
        dekWrappingNonce: try fixture.data(fixture.inputs, "wrap_nonce")
      )
    )

    let create = try await service.createWallet(
      deviceName: "iPhone 16 Pro",
      plaintext: try fixture.data(fixture.inputs, "wallet_plaintext"),
      dekID: try fixture.string(fixture.inputs, "dek_id"),
      blobVersion: try fixture.int(fixture.inputs, "blob_version"),
      wrappingVersion: try fixture.int(fixture.inputs, "wrapping_version")
    )
    let unlock = try await service.unlockWallet(walletID: create.walletID)
    let completed = await client.completedRequest
    let registrationPayload = String(
      decoding: await client.registrationPayload ?? Data(), as: UTF8.self)
    let selfTestPayload = String(decoding: await client.selfTestPayload ?? Data(), as: UTF8.self)

    XCTAssertEqual(
      create.encryptedRecord.encryptedWalletBlob,
      try fixture.string(fixture.expected, "encrypted_wallet_blob"))
    XCTAssertEqual(
      completed?.keyWrapping.wrappedDEK, try fixture.string(fixture.expected, "wrapped_dek"))
    XCTAssertEqual(
      completed?.encryptedBlobAad, try fixture.string(fixture.expected, "wallet_blob_aad_hash"))
    XCTAssertEqual(
      completed?.keyWrapping.wrappedDEKAad,
      try fixture.string(fixture.expected, "dek_wrapping_aad_hash"))
    XCTAssertEqual(unlock.plaintext, try fixture.data(fixture.inputs, "wallet_plaintext"))
    XCTAssertFalse(registrationPayload.contains("IOS_LOCAL_PRF_RESULT_MUST_NOT_ESCAPE"))
    XCTAssertFalse(selfTestPayload.contains("IOS_LOCAL_PRF_RESULT_MUST_NOT_ESCAPE"))
    let missingVersion = try await versionStore.lastSeenWalletVersion(walletID: "missing")
    XCTAssertNil(missingVersion)
    print(
      "CREATE_UNLOCK_OBSERVABLE iOS wallet=\(create.walletID) ciphertextBytes=\(try WalletBase64URL.decode(create.encryptedRecord.encryptedWalletBlob).count) plaintextBytes=\(unlock.plaintext.count)"
    )
  }

  func testMissingPRFFailsBeforeEncryptedPersistence() async throws {
    let fixture = try WalletCryptoFixture.load()
    let credentialID = try fixture.string(fixture.inputs, "credential_id")
    let persistence = MemoryWalletPersistence()
    let service = PRFWalletCreateUnlockService(
      client: RecordingWalletInitClient(fixture: fixture),
      passkeys: FixturePasskeyProvider(credentialID: credentialID, prfOutput: Data()),
      persistence: persistence,
      versionStore: MemoryWalletVersionStore(),
      randomSource: DeterministicWalletRandomSource(
        walletDEK: try fixture.data(fixture.inputs, "wallet_dek"),
        walletBlobNonce: try fixture.data(fixture.inputs, "blob_nonce"),
        dekWrappingNonce: try fixture.data(fixture.inputs, "wrap_nonce")
      )
    )

    await xctAssertThrowsErrorAsync {
      try await service.createWallet(
        deviceName: "iPhone 16 Pro",
        plaintext: try fixture.data(fixture.inputs, "wallet_plaintext"),
        dekID: try fixture.string(fixture.inputs, "dek_id"),
        blobVersion: try fixture.int(fixture.inputs, "blob_version"),
        wrappingVersion: try fixture.int(fixture.inputs, "wrapping_version")
      )
    }
    await xctAssertThrowsErrorAsync {
      try await persistence.load(walletID: try fixture.string(fixture.inputs, "wallet_id"))
    }
  }

  func testTamperedUnlockMaterialsFailBeforePlaintextRelease() async throws {
    for tamper in WalletUnlockTamper.allCases {
      let fixture = try WalletCryptoFixture.load()
      let credentialID = try fixture.string(fixture.inputs, "credential_id")
      let client = RecordingWalletInitClient(fixture: fixture)
      let service = PRFWalletCreateUnlockService(
        client: client,
        passkeys: FixturePasskeyProvider(
          credentialID: credentialID,
          prfOutput: try fixture.data(fixture.inputs, "prf_output")
        ),
        persistence: MemoryWalletPersistence(),
        versionStore: MemoryWalletVersionStore(),
        randomSource: DeterministicWalletRandomSource(
          walletDEK: try fixture.data(fixture.inputs, "wallet_dek"),
          walletBlobNonce: try fixture.data(fixture.inputs, "blob_nonce"),
          dekWrappingNonce: try fixture.data(fixture.inputs, "wrap_nonce")
        )
      )
      let create = try await service.createWallet(
        deviceName: "iPhone 16 Pro",
        plaintext: try fixture.data(fixture.inputs, "wallet_plaintext"),
        dekID: try fixture.string(fixture.inputs, "dek_id"),
        blobVersion: try fixture.int(fixture.inputs, "blob_version"),
        wrappingVersion: try fixture.int(fixture.inputs, "wrapping_version")
      )

      await client.tamperNextUnlock(tamper)
      await xctAssertThrowsErrorAsync {
        try await service.unlockWallet(walletID: create.walletID)
      }
    }
  }

  func testCreateUsesAssertionLocalPRFOutputForKEKWithoutSecondProviderDerivation()
    async throws
  {
    let fixture = try WalletCryptoFixture.load()
    let credentialID = try fixture.string(fixture.inputs, "credential_id")
    let provider = AssertionLocalOutputPasskeyProvider(
      credentialID: credentialID,
      localPRFOutput: try fixture.data(fixture.inputs, "prf_output")
    )
    let client = RecordingWalletInitClient(fixture: fixture)
    let service = PRFWalletCreateUnlockService(
      client: client,
      passkeys: provider,
      persistence: MemoryWalletPersistence(),
      versionStore: MemoryWalletVersionStore(),
      randomSource: DeterministicWalletRandomSource(
        walletDEK: try fixture.data(fixture.inputs, "wallet_dek"),
        walletBlobNonce: try fixture.data(fixture.inputs, "blob_nonce"),
        dekWrappingNonce: try fixture.data(fixture.inputs, "wrap_nonce")
      )
    )

    _ = try await service.createWallet(
      deviceName: "iPhone 16 Pro",
      plaintext: try fixture.data(fixture.inputs, "wallet_plaintext"),
      dekID: try fixture.string(fixture.inputs, "dek_id"),
      blobVersion: try fixture.int(fixture.inputs, "blob_version"),
      wrappingVersion: try fixture.int(fixture.inputs, "wrapping_version")
    )

    let completed = await client.completedRequest
    XCTAssertEqual(
      completed?.keyWrapping.wrappedDEK,
      try fixture.string(fixture.expected, "wrapped_dek")
    )
    let deriveLocalKeyCalls = await provider.deriveLocalKeyCalls
    XCTAssertEqual(deriveLocalKeyCalls, 0)
  }
}

actor AssertionLocalOutputPasskeyProvider: PasskeyWalletProvider {
  let credentialID: String
  let localPRFOutput: Data
  private(set) var deriveLocalKeyCalls = 0

  init(credentialID: String, localPRFOutput: Data) {
    self.credentialID = credentialID
    self.localPRFOutput = localPRFOutput
  }

  func register(optionsJSON: Data) async throws -> PasskeyRegistrationResult {
    PasskeyRegistrationResult(
      credentialID: credentialID,
      clientObservedPRFEnabled: true,
      credentialJSON: Data(
        """
        {
          "id":"\(credentialID)",
          "rawId":"\(credentialID)",
          "type":"public-key",
          "response":{
            "clientDataJSON":"AA",
            "attestationObject":"AA",
            "publicKeyAlgorithm":-7
          },
          "clientExtensionResults":{"prf":{"enabled":true}}
        }
        """.utf8
      )
    )
  }

  func assertPRF(options: WalletPRFOptions) async throws -> PasskeyPRFAssertionResult {
    guard let prfInput = options.prfInputsByCredential[credentialID] else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    return PasskeyPRFAssertionResult(
      credentialID: credentialID,
      prfInput: try WalletBase64URL.decode(prfInput),
      localPRFOutput: localPRFOutput,
      assertionJSON: Data(
        """
        {
          "id":"\(credentialID)",
          "rawId":"\(credentialID)",
          "type":"public-key",
          "response":{
            "clientDataJSON":"AA",
            "authenticatorData":"AA",
            "signature":"AA"
          },
          "clientExtensionResults":{"prf":{"enabled":true}}
        }
        """.utf8
      )
    )
  }

  func deriveLocalKey(
    for request: PasskeyPRFRequest,
    parameters: PRFKeyDerivationParameters
  ) async throws -> LocalDerivedKey {
    deriveLocalKeyCalls += 1
    throw PasskeyPRFProviderError.unavailable
  }
}
