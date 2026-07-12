import CryptoKit
import Foundation

@available(macOS 10.15, iOS 13.0, *)
public struct PairingQRCodePayload: Equatable, Sendable {
  public let sessionID: String
  public let walletID: String
  public let walletVersion: Int
  public let d1EphemeralPublicKey: String
  public let d1DeviceName: String
  public let expiresAt: String

  public init(
    sessionID: String,
    walletID: String,
    walletVersion: Int,
    d1EphemeralPublicKey: String,
    d1DeviceName: String,
    expiresAt: String
  ) {
    self.sessionID = sessionID
    self.walletID = walletID
    self.walletVersion = walletVersion
    self.d1EphemeralPublicKey = d1EphemeralPublicKey
    self.d1DeviceName = d1DeviceName
    self.expiresAt = expiresAt
  }

  public func canonicalJSON() -> String {
    PairingCanonicalJSON.object([
      "d1DeviceName": d1DeviceName,
      "d1EphemeralPublicKey": d1EphemeralPublicKey,
      "expiresAt": expiresAt,
      "protocol": "wallet-pairing-qr:v1",
      "sessionId": sessionID,
      "walletId": walletID,
      "walletVersion": walletVersion,
    ])
  }

  public func hashBase64URL() -> String {
    WalletBase64URL.encode(Data(SHA256.hash(data: Data(canonicalJSON().utf8))))
  }
}
