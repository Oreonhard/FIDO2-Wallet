import Foundation
import XCTest

@testable import PRFWallet

final class RollbackGuardTests: XCTestCase {
  func testLowerWalletVersionIsRejectedBeforeDecrypt() async throws {
    let fixture = try WalletCryptoFixture.load()
    let walletID = try fixture.string(fixture.inputs, "wallet_id")
    let store = MemoryWalletVersionStore()
    try await store.storeLastSeenWalletVersion(
      try fixture.int(fixture.inputs, "wallet_version"), walletID: walletID)

    await xctAssertThrowsErrorAsync {
      try await WalletRollbackGuard(versionStore: store).validate(
        walletID: walletID, walletVersion: 1)
    } errorHandler: { error in
      XCTAssertEqual(error as? WalletCreateUnlockError, .rollbackDetected)
    }
  }

  func testWrongCredentialMappingIsRejectedBeforeUnwrap() async throws {
    let fixture = try WalletCryptoFixture.load()
    let wrongCredentialID = "cred_wrong_mapping"
    let client = RecordingWalletInitClient(fixture: fixture)
    let service = PRFWalletCreateUnlockService(
      client: client,
      passkeys: FixturePasskeyProvider(
        credentialID: wrongCredentialID,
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

    await xctAssertThrowsErrorAsync {
      try await service.createWallet(
        deviceName: "iPhone 16 Pro",
        plaintext: try fixture.data(fixture.inputs, "wallet_plaintext"),
        dekID: try fixture.string(fixture.inputs, "dek_id"),
        blobVersion: try fixture.int(fixture.inputs, "blob_version"),
        wrappingVersion: try fixture.int(fixture.inputs, "wrapping_version")
      )
    } errorHandler: { error in
      XCTAssertEqual(error as? WalletCreateUnlockError, .credentialMappingMismatch)
    }
  }

  func testTamperedHighVersionUnlockDoesNotAdvanceLastSeenVersion() async throws {
    let fixture = try WalletCryptoFixture.load()
    let credentialID = try fixture.string(fixture.inputs, "credential_id")
    let walletID = try fixture.string(fixture.inputs, "wallet_id")
    let initialVersion = try fixture.int(fixture.inputs, "wallet_version")
    let client = RecordingWalletInitClient(fixture: fixture)
    let versionStore = MemoryWalletVersionStore()
    let service = PRFWalletCreateUnlockService(
      client: client,
      passkeys: FixturePasskeyProvider(
        credentialID: credentialID,
        prfOutput: try fixture.data(fixture.inputs, "prf_output")
      ),
      persistence: MemoryWalletPersistence(),
      versionStore: versionStore,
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
    let completedRequest = await client.completedRequest
    let completed = try XCTUnwrap(completedRequest)
    await client.overrideNextUnlock(
      completed.copy(
        walletVersion: initialVersion + 100,
        encryptedWalletBlob: WalletUnlockTamper.encryptedWalletBlob.apply(to: completed)
          .encryptedWalletBlob
      )
    )

    await xctAssertThrowsErrorAsync {
      try await service.unlockWallet(walletID: walletID)
    }
    let lastSeen = try await versionStore.lastSeenWalletVersion(walletID: walletID)
    XCTAssertEqual(
      lastSeen,
      initialVersion,
      "tampered high-version unlock must not advance rollback guard state before AEAD succeeds"
    )
  }

}
