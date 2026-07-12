import Foundation
import XCTest

@testable import PRFWallet

@available(macOS 10.15, iOS 13.0, *)
final class PairingHappyTests: XCTestCase {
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
      "PAIRING_HAPPY_OBSERVABLE iOS sas=\(d1SAS) ciphertextBytes=\(encrypted.count) transcriptHash=\(transcript.hashBase64URL())"
    )
  }
}
