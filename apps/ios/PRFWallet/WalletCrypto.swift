import CryptoKit
import Foundation

@available(macOS 10.15, iOS 13.0, *)
enum WalletCrypto {
  static let keyBytes = 32
  static let nonceBytes = 12
  static let tagBytes = 16

  static func sha256(_ data: Data) -> Data {
    Data(SHA256.hash(data: data))
  }

  static func derivePRFInput(
    rpID: String,
    walletID: String,
    credentialID: String,
    wrappingVersion: Int,
    clientRandom: Data,
    serverRandom: Data
  ) throws -> Data {
    guard clientRandom.count == keyBytes, serverRandom.count == keyBytes else {
      throw WalletCreateUnlockError.invalidRandomLength
    }
    var material = Data(
      "wallet-prf-input:v1\(rpID)\(walletID)\(credentialID)\(wrappingVersion)".utf8)
    material.append(clientRandom)
    material.append(serverRandom)
    return sha256(material)
  }

  static func hkdfSalt(rpID: String, userID: String, walletID: String) -> Data {
    sha256(Data("wallet-kek-hkdf-salt:v1\(rpID)\(userID)\(walletID)".utf8))
  }

  static func kdfInfo(
    rpID: String,
    userID: String,
    walletID: String,
    credentialID: String,
    wrappingVersion: Int
  ) -> String {
    "wallet-kek:v1\(rpID)\(userID)\(walletID)\(credentialID)\(wrappingVersion)"
  }

  static func walletBlobAAD(
    rpID: String,
    userID: String,
    walletID: String,
    walletVersion: Int,
    blobVersion: Int,
    dekID: String
  ) -> String {
    #"{"aead_alg":"AES-GCM-256","blob_version":\#(blobVersion),"dek_id":"\#(dekID)","purpose":"wallet-blob","rp_id":"\#(rpID)","user_id":"\#(userID)","wallet_id":"\#(walletID)","wallet_version":\#(walletVersion)}"#
  }

  static func dekWrappingAAD(
    rpID: String,
    userID: String,
    walletID: String,
    credentialID: String,
    prfInputHash: String,
    wrappingVersion: Int,
    kdfInfoHash: String,
    dekID: String
  ) -> String {
    #"{"credential_id":"\#(credentialID)","dek_id":"\#(dekID)","kdf_alg":"HKDF-SHA256","kdf_info_hash":"\#(kdfInfoHash)","prf_input_hash":"\#(prfInputHash)","purpose":"wallet-dek-wrap","rp_id":"\#(rpID)","user_id":"\#(userID)","wallet_id":"\#(walletID)","wrapping_alg":"AES-GCM-256","wrapping_version":\#(wrappingVersion)}"#
  }

  static func aadHash(_ aad: String) -> String {
    WalletBase64URL.encode(sha256(Data(aad.utf8)))
  }

  static func encryptWithRawKey(key: Data, nonce: Data, plaintext: Data, aad: String) throws -> Data
  {
    guard key.count == keyBytes else { throw WalletCreateUnlockError.invalidKeyLength }
    guard nonce.count == nonceBytes else { throw WalletCreateUnlockError.invalidRandomLength }
    let sealed = try AES.GCM.seal(
      plaintext,
      using: SymmetricKey(data: key),
      nonce: AES.GCM.Nonce(data: nonce),
      authenticating: Data(aad.utf8)
    )
    guard let combined = sealed.combined else {
      throw WalletCreateUnlockError.cryptoFailed
    }
    return Data(combined.dropFirst(nonceBytes))
  }

  static func decryptWithRawKey(key: Data, nonce: Data, ciphertext: Data, aad: String) throws
    -> Data
  {
    guard key.count == keyBytes else { throw WalletCreateUnlockError.invalidKeyLength }
    guard nonce.count == nonceBytes else { throw WalletCreateUnlockError.invalidRandomLength }
    guard ciphertext.count >= tagBytes else {
      throw WalletCreateUnlockError.invalidCiphertextLength
    }
    do {
      return try AES.GCM.open(
        AES.GCM.SealedBox(combined: nonce + ciphertext),
        using: SymmetricKey(data: key),
        authenticating: Data(aad.utf8)
      )
    } catch {
      throw WalletCreateUnlockError.cryptoFailed
    }
  }
}
