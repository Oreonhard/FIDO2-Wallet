import Foundation
import XCTest

@testable import PRFWallet

final class PayloadSanitizerTests: XCTestCase {
  func testAssertionPRFResultsAreRemovedFromServerBoundJSON() throws {
    let input = Data(
      #"""
      {
        "id":"AA",
        "rawId":"AA",
        "type":"public-key",
        "response":{"clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"},
        "clientExtensionResults":{
          "prf":{"enabled":true,"results":{"first":"IOS_PRF_RESULT_SENTINEL"}}
        }
      }
      """#.utf8
    )

    let output = try ServerVerifyPayloadBuilder().build(from: input, ceremony: .assertion)
    let serialized = String(decoding: output, as: UTF8.self)

    XCTAssertFalse(serialized.contains("results"))
    XCTAssertFalse(serialized.contains("IOS_PRF_RESULT_SENTINEL"))
  }

  func testForbiddenLocalSecretsAreRejectedFromGenericServerPayloads() throws {
    XCTAssertThrowsError(
      try WalletServerPayloadEncoder.encodeJSONObject([
        "walletId": "wallet_vector_01",
        "walletDEK": "IOS_DEK_SENTINEL",
      ])
    ) { error in
      guard case ServerVerifyPayloadError.forbiddenLocalSecret = error else {
        return XCTFail("Unexpected error: \(error)")
      }
    }
  }

  func testCompleteRequestServerPayloadContainsOnlyCiphertextAndWrappingMetadata() async throws {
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

    _ = try await service.createWallet(
      deviceName: "iPhone 16 Pro",
      plaintext: try fixture.data(fixture.inputs, "wallet_plaintext"),
      dekID: try fixture.string(fixture.inputs, "dek_id"),
      blobVersion: try fixture.int(fixture.inputs, "blob_version"),
      wrappingVersion: try fixture.int(fixture.inputs, "wrapping_version")
    )
    let completedRequest = await client.completedRequest
    let payload = try XCTUnwrap(completedRequest).serverPayloadData()
    let serialized = String(decoding: payload, as: UTF8.self)

    XCTAssertTrue(serialized.contains("encryptedWalletBlob"))
    XCTAssertTrue(serialized.contains("wrappedDEK"))
    XCTAssertFalse(serialized.localizedCaseInsensitiveContains("walletDEK"))
    XCTAssertFalse(serialized.contains("\"kek\""))
    XCTAssertFalse(serialized.localizedCaseInsensitiveContains("plaintext"))
    XCTAssertFalse(serialized.localizedCaseInsensitiveContains("prfOutput"))
  }
}

func xctAssertThrowsErrorAsync(
  _ expression: () async throws -> some Any,
  errorHandler: (Error) -> Void = { _ in },
  file: StaticString = #filePath,
  line: UInt = #line
) async {
  do {
    _ = try await expression()
    XCTFail("Expected async expression to throw", file: file, line: line)
  } catch {
    errorHandler(error)
  }
}
