import CoreFoundation
import Foundation

public enum CredentialRevokeReason: String, Sendable {
  case userRequest = "user_request"
  case deviceLost = "device_lost"
  case compromised
  case rotationRequired = "rotation_required"
}

public struct CredentialRevokeRequest: Sendable, Equatable {
  public let reason: CredentialRevokeReason
  public let expectedWalletVersion: Int

  public func serverPayloadData() throws -> Data {
    try WalletServerPayloadEncoder.encodeJSONObject([
      "reason": reason.rawValue,
      "expectedWalletVersion": expectedWalletVersion,
    ])
  }
}

public struct CredentialRevokeResponse: Sendable, Equatable {
  public let credentialID: String
  public let rotationRecommended: Bool
  public let revocationLimitation: String
}

public enum CredentialRevokeClient {
  public static let revocationLimitation =
    "server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"

  public static func request(
    reason: CredentialRevokeReason,
    expectedWalletVersion: Int
  ) -> CredentialRevokeRequest {
    CredentialRevokeRequest(reason: reason, expectedWalletVersion: expectedWalletVersion)
  }

  public static func parseResponse(
    _ data: Data,
    expectedCredentialID: String
  ) throws -> CredentialRevokeResponse {
    let object = try StrictJSONObjectParser.parse(data)
    guard try bool(object, key: "revoked", path: "$.revoked") == true else {
      throw ServerVerifyPayloadError.invalidField("$.revoked")
    }
    let credentialID = try ServerVerifyFields.requiredString(
      object,
      key: "credentialId",
      path: "$.credentialId"
    )
    guard credentialID == expectedCredentialID else {
      throw ServerVerifyPayloadError.invalidField("$.credentialId")
    }
    let limitation = try ServerVerifyFields.requiredString(
      object,
      key: "revocationLimitation",
      path: "$.revocationLimitation"
    )
    guard limitation == revocationLimitation else {
      throw ServerVerifyPayloadError.invalidField("$.revocationLimitation")
    }
    return CredentialRevokeResponse(
      credentialID: credentialID,
      rotationRecommended: try bool(
        object,
        key: "rotationRecommended",
        path: "$.rotationRecommended"
      ),
      revocationLimitation: limitation
    )
  }

  private static func bool(
    _ source: [String: Any],
    key: String,
    path: String
  ) throws -> Bool {
    guard let number = source[key] as? NSNumber,
      CFGetTypeID(number) == CFBooleanGetTypeID()
    else {
      throw ServerVerifyPayloadError.invalidField(path)
    }
    return number.boolValue
  }
}
