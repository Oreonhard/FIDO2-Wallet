import Foundation
import XCTest

@testable import PRFWallet

@available(macOS 11.0, iOS 14.0, *)
final class DekRotationServiceTests: XCTestCase {
  func testRotationSuccessZeroizesOwnedDekNonceAndPrfBeforeReturning() throws {
    let recorder = DekRotationSensitiveBufferRecorder()
    let service = DekRotationService(
      randomSource: SequenceWalletRandomSource(values: [
        DekRotationTestSupport.newDEK,
        Data(repeating: 0x45, count: 12),
        Data(repeating: 0x46, count: 12),
      ]),
      sensitiveBufferFactory: recorder.makeBuffer
    )

    _ = try service.rotate(
      DekRotationTestSupport.request(credentials: [DekRotationTestSupport.activeCredential()])
    )

    let snapshots = recorder.snapshots()
    XCTAssertEqual(
      snapshots,
      [
        .init(material: .walletDEK, length: 32, zeroized: true),
        .init(material: .blobNonce, length: 12, zeroized: true),
        .init(material: .credentialPRFOutput(credentialID: "cred_active"), length: 32, zeroized: true),
        .init(material: .credentialWrappingNonce(credentialID: "cred_active"), length: 12, zeroized: true),
      ]
    )
    printZeroizeObservable(scenario: "success", labels: ["dek", "blobNonce", "prf", "wrapNonce"], snapshots: snapshots)
  }

  func testRotationAuthenticationFailureZeroizesOwnedDekNonceAndPrfBeforeThrowing() throws {
    let recorder = DekRotationSensitiveBufferRecorder()
    let service = DekRotationService(
      randomSource: SequenceWalletRandomSource(values: [
        DekRotationTestSupport.newDEK,
        Data(repeating: 0x55, count: 12),
      ]),
      sensitiveBufferFactory: recorder.makeBuffer
    )

    XCTAssertThrowsError(
      try service.rotate(
        DekRotationTestSupport.request(credentials: [
          DekRotationTestSupport.activeCredential(prfOutput: Data(repeating: 0x31, count: 31))
        ])
      )
    )
    let snapshots = recorder.snapshots()
    XCTAssertEqual(
      snapshots,
      [
        .init(material: .walletDEK, length: 32, zeroized: true),
        .init(material: .blobNonce, length: 12, zeroized: true),
        .init(material: .credentialPRFOutput(credentialID: "cred_active"), length: 31, zeroized: true),
      ]
    )
    printZeroizeObservable(scenario: "authentication_failure", labels: ["dek", "blobNonce", "prf"], snapshots: snapshots)
  }

  func testRotationEncryptionFailureZeroizesOwnedDekNonceAndPrfBeforeThrowing() throws {
    let recorder = DekRotationSensitiveBufferRecorder()
    let service = DekRotationService(
      randomSource: SequenceWalletRandomSource(values: [
        DekRotationTestSupport.newDEK,
        Data(repeating: 0x65, count: 12),
        Data(repeating: 0x66, count: 11),
      ], strictByteCounts: false),
      sensitiveBufferFactory: recorder.makeBuffer
    )

    XCTAssertThrowsError(
      try service.rotate(
        DekRotationTestSupport.request(credentials: [DekRotationTestSupport.activeCredential()])
      )
    )
    let snapshots = recorder.snapshots()
    XCTAssertEqual(
      snapshots,
      [
        .init(material: .walletDEK, length: 32, zeroized: true),
        .init(material: .blobNonce, length: 12, zeroized: true),
        .init(material: .credentialPRFOutput(credentialID: "cred_active"), length: 32, zeroized: true),
        .init(material: .credentialWrappingNonce(credentialID: "cred_active"), length: 11, zeroized: true),
      ]
    )
    printZeroizeObservable(scenario: "encryption_failure", labels: ["dek", "blobNonce", "prf", "wrapNonce"], snapshots: snapshots)
  }

  func testRotationUsesDeterministicEntropyForFreshDekBlobAndActiveWrappings() throws {
    let service = DekRotationService(
      randomSource: SequenceWalletRandomSource(values: [
        DekRotationTestSupport.newDEK,
        Data(repeating: 0x45, count: 12),
        Data(repeating: 0x46, count: 12),
        Data(repeating: 0x47, count: 12),
      ])
    )
    let request = DekRotationTestSupport.request(
      credentials: [
        DekRotationTestSupport.activeCredential("cred_active"),
        CredentialRotationInput.revoked(credentialID: "cred_revoked"),
      ],
      recoveries: [DekRotationTestSupport.activeRecovery()]
    )

    let rotated = try service.rotate(request)
    let unwrappedDEK = try DekRotationTestSupport.unwrapCredentialDEK(
      rotated.activeKeyWrappings[0],
      request: rotated
    )
    let payload = try rotated.serverPayloadData()

    XCTAssertEqual(rotated.expectedWalletVersion, 3)
    XCTAssertEqual(rotated.walletVersion, 4)
    XCTAssertEqual(try WalletBase64URL.decode(rotated.encryptedBlobNonce), Data(repeating: 0x45, count: 12))
    XCTAssertEqual(unwrappedDEK, DekRotationTestSupport.newDEK)
    XCTAssertNotEqual(unwrappedDEK, DekRotationTestSupport.oldDEK)
    XCTAssertEqual(rotated.activeKeyWrappings.map(\.credentialID), ["cred_active"])
    XCTAssertEqual(rotated.activeRecoveryWrappings.map(\.recoveryKeyID), ["recovery_active"])
    XCTAssertEqual(
      rotated.activeRecoveryWrappings[0].kdfSalt,
      "LpV8E0gk5ukUP4N1NfQb2cZtcnzwahpd5pGkuYrqh54"
    )
    XCTAssertEqual(
      rotated.activeRecoveryWrappings[0].kdfInfo,
      "wallet-recovery:v1:wallet.example.test:user_rotation:wallet_rotation:2"
    )
    XCTAssertEqual(
      rotated.activeRecoveryWrappings[0].wrappedDEKAad,
      "oivwrozKyOLaPSW31v16ytKAuFa8yq3ZqwUn0fjo1mk"
    )
    XCTAssertNil(payload.range(of: DekRotationTestSupport.plaintext))
    XCTAssertNil(payload.range(of: DekRotationTestSupport.newDEK))
  }

  func testOldWrappingCannotDecryptLatestBlob() async throws {
    let oldWrapping = try await oldWalletRequest().keyWrapping
    let service = DekRotationService(
      randomSource: SequenceWalletRandomSource(values: [
        DekRotationTestSupport.newDEK,
        Data(repeating: 0x51, count: 12),
        Data(repeating: 0x52, count: 12),
      ])
    )
    let rotated = try service.rotate(
      DekRotationTestSupport.request(credentials: [DekRotationTestSupport.activeCredential()])
    )
    let latestWithOldWrapping = WalletCompleteRequest(
      walletVersion: rotated.walletVersion,
      blobVersion: rotated.blobVersion,
      dekID: rotated.dekID,
      aeadAlg: rotated.aeadAlg,
      encryptedWalletBlob: rotated.encryptedWalletBlob,
      encryptedBlobNonce: rotated.encryptedBlobNonce,
      encryptedBlobAad: rotated.encryptedBlobAad,
      keyWrapping: oldWrapping
    )

    await xctAssertThrowsErrorAsync {
      try await decrypt(latestWithOldWrapping, wrapping: oldWrapping)
    }

    try printRotationObservable(rotated: rotated, oldWrappingFailed: true)
  }

  func testRotationFailureReturnsNoPartialPayload() throws {
    let service = DekRotationService(
      randomSource: SequenceWalletRandomSource(values: [
        DekRotationTestSupport.newDEK,
        Data(repeating: 0x61, count: 12),
        Data(repeating: 0x62, count: 12),
      ])
    )
    var payload: WalletRotationCompleteRequest?

    XCTAssertThrowsError(
      payload = try service.rotate(
        DekRotationTestSupport.request(credentials: [
          DekRotationTestSupport.activeCredential("cred_one"),
          DekRotationTestSupport.activeCredential("cred_two"),
        ])
      )
    )
    XCTAssertNil(payload)
  }

  private func oldWalletRequest() async throws -> WalletCompleteRequest {
    let service = PRFWalletCreateUnlockService(
      client: RecordingWalletInitClient(fixture: try WalletCryptoFixture.load()),
      passkeys: FixturePasskeyProvider(
        credentialID: "cred_active",
        prfOutput: DekRotationTestSupport.prfOutput
      ),
      persistence: MemoryWalletPersistence(),
      versionStore: MemoryWalletVersionStore(),
      randomSource: SequenceWalletRandomSource(values: [
        DekRotationTestSupport.oldDEK,
        Data(repeating: 0x21, count: 12),
        Data(repeating: 0x22, count: 12),
      ]),
      rpID: DekRotationTestSupport.rpID,
      userID: DekRotationTestSupport.userID
    )
    return try await service.encryptedRequest(
      walletID: DekRotationTestSupport.walletID,
      walletVersion: 3,
      credentialID: "cred_active",
      assertionPRFInput: DekRotationTestSupport.prfInput,
      assertionPRFOutput: DekRotationTestSupport.prfOutput,
      plaintext: DekRotationTestSupport.plaintext,
      dekID: "dek_old",
      blobVersion: 1,
      wrappingVersion: 3
    )
  }

  private func decrypt(
    _ request: WalletCompleteRequest,
    wrapping: WalletKeyWrapping
  ) async throws -> Data {
    let service = PRFWalletCreateUnlockService(
      client: RecordingWalletInitClient(fixture: try WalletCryptoFixture.load()),
      passkeys: FixturePasskeyProvider(
        credentialID: wrapping.credentialID,
        prfOutput: DekRotationTestSupport.prfOutput
      ),
      persistence: MemoryWalletPersistence(),
      versionStore: MemoryWalletVersionStore(),
      rpID: DekRotationTestSupport.rpID,
      userID: DekRotationTestSupport.userID
    )
    return try await service.decrypt(
      walletID: DekRotationTestSupport.walletID,
      ciphertext: request,
      keyWrapping: wrapping,
      assertionPRFOutput: DekRotationTestSupport.prfOutput
    )
  }

  private func printRotationObservable(
    rotated: WalletRotationCompleteRequest,
    oldWrappingFailed: Bool
  ) throws {
    let encryptedBlobBytes = try WalletBase64URL.decode(rotated.encryptedWalletBlob).count
    print(
      "TODO15_ROTATION_OBSERVABLE iOS encryptedBlobBytes=\(encryptedBlobBytes) oldWrappingLatestDecryptFailed=\(oldWrappingFailed)"
    )
  }

  private func printZeroizeObservable(
    scenario: String,
    labels: [String],
    snapshots: [DekRotationSensitiveBufferRecorder.Snapshot]
  ) {
    let fields = zip(labels, snapshots).map { name, snapshot in
      return "\(name)Length=\(snapshot.length) \(name)Zeroized=\(snapshot.zeroized)"
    }
    print("ROTATION_ZEROIZE_OBSERVABLE iOS scenario=\(scenario) \(fields.joined(separator: " "))")
  }
}
