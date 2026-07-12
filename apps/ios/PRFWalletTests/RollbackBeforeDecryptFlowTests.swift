import Foundation
import XCTest

@testable import PRFWallet

final class RollbackBeforeDecryptFlowTests: XCTestCase {
  func testLowerServerWalletVersionIsRejectedBeforeDecryptingTamperedCiphertext() async throws {
    let fixture = try WalletCryptoFixture.load()
    let credentialID = try fixture.string(fixture.inputs, "credential_id")
    let walletID = try fixture.string(fixture.inputs, "wallet_id")
    let initialVersion = try fixture.int(fixture.inputs, "wallet_version")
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

    _ = try await service.createWallet(
      deviceName: "iPhone 16 Pro",
      plaintext: try fixture.data(fixture.inputs, "wallet_plaintext"),
      dekID: try fixture.string(fixture.inputs, "dek_id"),
      blobVersion: try fixture.int(fixture.inputs, "blob_version"),
      wrappingVersion: try fixture.int(fixture.inputs, "wrapping_version")
    )
    let completedRequest = await client.completedRequest
    let completed = try XCTUnwrap(completedRequest)
    let tamperedLowerVersion = WalletUnlockTamper.encryptedBlobAad
      .apply(to: completed)
      .copy(walletVersion: initialVersion - 1)
    await client.overrideNextUnlock(tamperedLowerVersion)

    await xctAssertThrowsErrorAsync {
      try await service.unlockWallet(walletID: walletID)
    } errorHandler: { error in
      XCTAssertEqual(error as? WalletCreateUnlockError, .rollbackDetected)
    }
  }
}
