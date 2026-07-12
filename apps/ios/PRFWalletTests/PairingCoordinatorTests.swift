import Foundation
import XCTest

@testable import PRFWallet

@available(macOS 10.15, iOS 13.0, *)
final class PairingCoordinatorTests: XCTestCase {
  func testSASMatchesAndTranscriptMutationFailsDecryption() throws {
    let d1 = try PairingCoordinator.keyPair(rawPrivateKey: Data(repeating: 1, count: 32))
    let d2 = try PairingCoordinator.keyPair(rawPrivateKey: Data(repeating: 2, count: 32))
    let attacker = try PairingCoordinator.keyPair(rawPrivateKey: Data(repeating: 3, count: 32))
    let transcript = PairingTranscript(
      sessionID: "pair_ios",
      walletID: "wallet_ios",
      walletVersion: 4,
      d1EphemeralPublicKey: d1.publicKeyBase64URL,
      d2EphemeralPublicKey: d2.publicKeyBase64URL,
      d1DeviceName: "iPhone 16 Pro",
      d2DeviceName: "iPad Pro",
      newCredentialID: "cred_ios_new"
    )
    let mutated = PairingTranscript(
      sessionID: transcript.sessionID,
      walletID: transcript.walletID,
      walletVersion: transcript.walletVersion,
      d1EphemeralPublicKey: transcript.d1EphemeralPublicKey,
      d2EphemeralPublicKey: attacker.publicKeyBase64URL,
      d1DeviceName: transcript.d1DeviceName,
      d2DeviceName: transcript.d2DeviceName,
      newCredentialID: transcript.newCredentialID
    )
    let walletDEK = Data((0..<32).map(UInt8.init))
    let nonce = Data(repeating: 7, count: 12)

    let d1SAS = try PairingCoordinator.deriveSAS(
      privateKey: d1.privateKey,
      peerPublicKeyBase64URL: d2.publicKeyBase64URL,
      transcript: transcript
    )
    let d2SAS = try PairingCoordinator.deriveSAS(
      privateKey: d2.privateKey,
      peerPublicKeyBase64URL: d1.publicKeyBase64URL,
      transcript: transcript
    )
    let attackerSAS = try PairingCoordinator.deriveSAS(
      privateKey: d1.privateKey,
      peerPublicKeyBase64URL: attacker.publicKeyBase64URL,
      transcript: mutated
    )
    let encrypted = try PairingCoordinator.encryptDEK(
      walletDEK: walletDEK,
      nonce: nonce,
      privateKey: d1.privateKey,
      peerPublicKeyBase64URL: d2.publicKeyBase64URL,
      transcript: transcript
    )
    let decrypted = try PairingCoordinator.decryptDEK(
      encryptedDEK: encrypted,
      nonce: nonce,
      privateKey: d2.privateKey,
      peerPublicKeyBase64URL: d1.publicKeyBase64URL,
      transcript: transcript
    )

    XCTAssertEqual(d1SAS.count, 6)
    XCTAssertEqual(d1SAS, d2SAS)
    XCTAssertNotEqual(attackerSAS, d1SAS)
    XCTAssertEqual(decrypted, walletDEK)
    XCTAssertThrowsError(
      try PairingCoordinator.decryptDEK(
        encryptedDEK: encrypted,
        nonce: nonce,
        privateKey: d2.privateKey,
        peerPublicKeyBase64URL: d1.publicKeyBase64URL,
        transcript: mutated
      )
    )
    print(
      "PAIRING_IOS_OBSERVABLE sas=\(d1SAS) ciphertextBytes=\(encrypted.count) transcriptHash=\(transcript.hashBase64URL())"
    )
  }

  func testQRCodePinsD1PublicKey() throws {
    let d1 = try PairingCoordinator.keyPair(rawPrivateKey: Data(repeating: 9, count: 32))
    let qr = PairingQRCodePayload(
      sessionID: "pair_ios_qr",
      walletID: "wallet_ios",
      walletVersion: 4,
      d1EphemeralPublicKey: d1.publicKeyBase64URL,
      d1DeviceName: "iPhone 16 Pro",
      expiresAt: "2026-07-10T00:05:00.000Z"
    )
    let tampered = PairingQRCodePayload(
      sessionID: "pair_ios_qr",
      walletID: "wallet_ios",
      walletVersion: 4,
      d1EphemeralPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      d1DeviceName: "iPhone 16 Pro",
      expiresAt: "2026-07-10T00:05:00.000Z"
    )

    XCTAssertNotEqual(qr.hashBase64URL(), tampered.hashBase64URL())
  }

  func testServerQRCodeAndTranscriptHashVectorParity() throws {
    let qr = PairingQRCodePayload(
      sessionID: "pair_vector_14",
      walletID: "wallet_vector_14",
      walletVersion: 4,
      d1EphemeralPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      d1DeviceName: "Desk Phone",
      expiresAt: "2026-07-10T00:05:00.000Z"
    )
    let preRegistration = PairingTranscript(
      sessionID: "pair_vector_14",
      walletID: "wallet_vector_14",
      walletVersion: 4,
      d1EphemeralPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      d2EphemeralPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
      d1DeviceName: "Desk Phone",
      d2DeviceName: "Tablet"
    )
    let transfer = PairingTranscript(
      sessionID: "pair_vector_14",
      walletID: "wallet_vector_14",
      walletVersion: 4,
      d1EphemeralPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      d2EphemeralPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
      d1DeviceName: "Desk Phone",
      d2DeviceName: "Tablet",
      newCredentialID: "cred_vector_14"
    )

    XCTAssertEqual(qr.hashBase64URL(), "1lPcwrYvMPgsY80jB5GIxoBGaejByK3UsCn3JJNmAXg")
    XCTAssertEqual(
      preRegistration.hashBase64URL(),
      "Ar_u_G2-BnKGkCLkod3kmchubKKN4WXJZ5U3u_j2YR8"
    )
    XCTAssertEqual(transfer.hashBase64URL(), "kiZgEQnt8I7b54K-kMHUKExCCUL-OXRNZ-_8rGtAd-g")
  }
}
