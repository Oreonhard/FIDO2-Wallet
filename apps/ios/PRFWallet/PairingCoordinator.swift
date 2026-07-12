import CryptoKit
import Foundation

private let pairingNonceBytes = 12

public enum PairingCoordinatorError: Error, Equatable, Sendable {
  case invalidPeerPublicKey
  case invalidNonceLength
  case authenticationFailed
}

@available(macOS 10.15, iOS 13.0, *)
public struct PairingX25519KeyPair: Sendable {
  public let privateKey: Curve25519.KeyAgreement.PrivateKey
  public let publicKeyBase64URL: String

  public init(privateKey: Curve25519.KeyAgreement.PrivateKey) {
    self.privateKey = privateKey
    self.publicKeyBase64URL = WalletBase64URL.encode(privateKey.publicKey.rawRepresentation)
  }
}

@available(macOS 10.15, iOS 13.0, *)
public enum PairingCoordinator {
  public static func generateKeyPair() -> PairingX25519KeyPair {
    PairingX25519KeyPair(privateKey: Curve25519.KeyAgreement.PrivateKey())
  }

  public static func keyPair(rawPrivateKey: Data) throws -> PairingX25519KeyPair {
    PairingX25519KeyPair(privateKey: try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: rawPrivateKey))
  }

  public static func deriveSAS(
    privateKey: Curve25519.KeyAgreement.PrivateKey,
    peerPublicKeyBase64URL: String,
    transcript: PairingTranscript
  ) throws -> String {
    let key = try symmetricKey(
      privateKey: privateKey,
      peerPublicKeyBase64URL: peerPublicKeyBase64URL,
      transcript: transcript,
      info: Data("wallet-pairing:sas:v1".utf8),
      outputByteCount: 4
    )
    let bytes = key.withUnsafeBytes { Data($0) }
    let b0 = UInt32(bytes[0]) << 24
    let b1 = UInt32(bytes[1]) << 16
    let b2 = UInt32(bytes[2]) << 8
    let value = b0 | b1 | b2 | UInt32(bytes[3])
    return String(format: "%06u", value % 1_000_000)
  }

  public static func encryptDEK(
    walletDEK: Data,
    nonce: Data,
    privateKey: Curve25519.KeyAgreement.PrivateKey,
    peerPublicKeyBase64URL: String,
    transcript: PairingTranscript
  ) throws -> Data {
    guard nonce.count == pairingNonceBytes else {
      throw PairingCoordinatorError.invalidNonceLength
    }
    let sealed = try AES.GCM.seal(
      walletDEK,
      using: try dekTransferKey(
        privateKey: privateKey,
        peerPublicKeyBase64URL: peerPublicKeyBase64URL,
        transcript: transcript
      ),
      nonce: AES.GCM.Nonce(data: nonce),
      authenticating: Data(transcript.canonicalJSON().utf8)
    )
    guard let combined = sealed.combined else {
      throw PairingCoordinatorError.authenticationFailed
    }
    return Data(combined.dropFirst(pairingNonceBytes))
  }

  public static func decryptDEK(
    encryptedDEK: Data,
    nonce: Data,
    privateKey: Curve25519.KeyAgreement.PrivateKey,
    peerPublicKeyBase64URL: String,
    transcript: PairingTranscript
  ) throws -> Data {
    guard nonce.count == pairingNonceBytes else {
      throw PairingCoordinatorError.invalidNonceLength
    }
    do {
      return try AES.GCM.open(
        AES.GCM.SealedBox(combined: nonce + encryptedDEK),
        using: try dekTransferKey(
          privateKey: privateKey,
          peerPublicKeyBase64URL: peerPublicKeyBase64URL,
          transcript: transcript
        ),
        authenticating: Data(transcript.canonicalJSON().utf8)
      )
    } catch {
      throw PairingCoordinatorError.authenticationFailed
    }
  }

  private static func dekTransferKey(
    privateKey: Curve25519.KeyAgreement.PrivateKey,
    peerPublicKeyBase64URL: String,
    transcript: PairingTranscript
  ) throws -> SymmetricKey {
    try symmetricKey(
      privateKey: privateKey,
      peerPublicKeyBase64URL: peerPublicKeyBase64URL,
      transcript: transcript,
      info: Data("wallet-pairing:dek-transfer:v1".utf8),
      outputByteCount: 32
    )
  }

  private static func symmetricKey(
    privateKey: Curve25519.KeyAgreement.PrivateKey,
    peerPublicKeyBase64URL: String,
    transcript: PairingTranscript,
    info: Data,
    outputByteCount: Int
  ) throws -> SymmetricKey {
    let peerData = try WalletBase64URL.decode(peerPublicKeyBase64URL)
    guard let peerPublicKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerData)
    else {
      throw PairingCoordinatorError.invalidPeerPublicKey
    }
    return try privateKey.sharedSecretFromKeyAgreement(with: peerPublicKey)
      .hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: try WalletBase64URL.decode(transcript.hashBase64URL()),
        sharedInfo: info,
        outputByteCount: outputByteCount
      )
  }
}
