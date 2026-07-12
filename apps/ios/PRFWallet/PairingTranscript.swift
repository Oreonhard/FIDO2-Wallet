import CryptoKit
import Foundation

@available(macOS 10.15, iOS 13.0, *)
public struct PairingTranscript: Equatable, Sendable {
  public let sessionID: String
  public let walletID: String
  public let walletVersion: Int
  public let d1EphemeralPublicKey: String
  public let d2EphemeralPublicKey: String
  public let d1DeviceName: String
  public let d2DeviceName: String
  public let newCredentialID: String?

  public init(
    sessionID: String,
    walletID: String,
    walletVersion: Int,
    d1EphemeralPublicKey: String,
    d2EphemeralPublicKey: String,
    d1DeviceName: String,
    d2DeviceName: String,
    newCredentialID: String? = nil
  ) {
    self.sessionID = sessionID
    self.walletID = walletID
    self.walletVersion = walletVersion
    self.d1EphemeralPublicKey = d1EphemeralPublicKey
    self.d2EphemeralPublicKey = d2EphemeralPublicKey
    self.d1DeviceName = d1DeviceName
    self.d2DeviceName = d2DeviceName
    self.newCredentialID = newCredentialID
  }

  public func canonicalJSON() -> String {
    var fields: [String: Any] = [
      "d1DeviceName": d1DeviceName,
      "d1EphemeralPublicKey": d1EphemeralPublicKey,
      "d2DeviceName": d2DeviceName,
      "d2EphemeralPublicKey": d2EphemeralPublicKey,
      "protocol": "wallet-pairing:v1",
      "sessionId": sessionID,
      "walletId": walletID,
      "walletVersion": walletVersion,
    ]
    if let newCredentialID {
      fields["newCredentialId"] = newCredentialID
    }
    return PairingCanonicalJSON.object(fields)
  }

  public func hashBase64URL() -> String {
    WalletBase64URL.encode(Data(SHA256.hash(data: Data(canonicalJSON().utf8))))
  }
}

@available(macOS 10.15, iOS 13.0, *)
enum PairingCanonicalJSON {
  static func object(_ fields: [String: Any]) -> String {
    guard JSONSerialization.isValidJSONObject(fields),
      let data = try? JSONSerialization.data(
        withJSONObject: fields,
        options: [.sortedKeys, .withoutEscapingSlashes]
      ),
      let json = String(data: data, encoding: .utf8)
    else {
      preconditionFailure("invalid pairing canonical JSON")
    }
    return json
  }
}
