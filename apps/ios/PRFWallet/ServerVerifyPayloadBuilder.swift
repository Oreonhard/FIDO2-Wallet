import Foundation

public enum ServerVerifyCeremony: Sendable {
  case registration
  case assertion
}

public enum ServerVerifyPayloadError: Error, Equatable, Sendable {
  case invalidJSON
  case invalidField(String)
  case forbiddenLocalSecret(String)
  case requestTooComplex
}

public struct ServerVerifyPayloadBuilder: Sendable {
  private static let allowedTransports: Set<String> = [
    "ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb",
  ]

  public init() {}

  public func build(from credentialJSON: Data, ceremony: ServerVerifyCeremony) throws -> Data {
    let credential = try ServerVerifyInputGuard.parse(credentialJSON)
    try ServerVerifyInputGuard.validateSecrets(in: credential)

    var payload: [String: Any] = [
      "id": try ServerVerifyFields.requiredString(credential, key: "id", path: "$.id"),
      "rawId": try ServerVerifyFields.requiredString(
        credential,
        key: "rawId",
        path: "$.rawId"
      ),
      "type": try publicKeyType(credential),
      "response": try responsePayload(credential, ceremony: ceremony),
    ]

    if let attachment = try ServerVerifyFields.optionalString(
      credential,
      key: "authenticatorAttachment",
      path: "$.authenticatorAttachment"
    ) {
      guard attachment == "platform" || attachment == "cross-platform" else {
        throw ServerVerifyPayloadError.invalidField("$.authenticatorAttachment")
      }
      payload["authenticatorAttachment"] = attachment
    }

    if let extensions = try ServerVerifyExtensionSanitizer.sanitize(credential),
      !extensions.isEmpty
    {
      payload["clientExtensionResults"] = extensions
    }

    try ServerVerifyInputGuard.validateSecrets(in: payload)
    do {
      return try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    } catch {
      throw ServerVerifyPayloadError.invalidJSON
    }
  }

  private func publicKeyType(_ credential: [String: Any]) throws -> String {
    let type = try ServerVerifyFields.requiredString(credential, key: "type", path: "$.type")
    guard type == "public-key" else {
      throw ServerVerifyPayloadError.invalidField("$.type")
    }
    return type
  }

  private func responsePayload(
    _ credential: [String: Any],
    ceremony: ServerVerifyCeremony
  ) throws -> [String: Any] {
    let response = try ServerVerifyFields.requiredObject(
      credential,
      key: "response",
      path: "$.response"
    )
    switch ceremony {
    case .registration:
      return try registrationResponse(response)
    case .assertion:
      return try assertionResponse(response)
    }
  }

  private func registrationResponse(_ response: [String: Any]) throws -> [String: Any] {
    var allowed: [String: Any] = [
      "clientDataJSON": try ServerVerifyFields.requiredString(
        response,
        key: "clientDataJSON",
        path: "$.response.clientDataJSON"
      ),
      "attestationObject": try ServerVerifyFields.requiredString(
        response,
        key: "attestationObject",
        path: "$.response.attestationObject"
      ),
    ]
    try ServerVerifyFields.copyOptionalString(
      from: response,
      key: "authenticatorData",
      path: "$.response.authenticatorData",
      into: &allowed
    )
    try ServerVerifyFields.copyOptionalString(
      from: response,
      key: "publicKey",
      path: "$.response.publicKey",
      into: &allowed
    )
    try copyAlgorithm(from: response, into: &allowed)
    try copyTransports(from: response, into: &allowed)
    return allowed
  }

  private func assertionResponse(_ response: [String: Any]) throws -> [String: Any] {
    var allowed: [String: Any] = [
      "clientDataJSON": try ServerVerifyFields.requiredString(
        response,
        key: "clientDataJSON",
        path: "$.response.clientDataJSON"
      ),
      "authenticatorData": try ServerVerifyFields.requiredString(
        response,
        key: "authenticatorData",
        path: "$.response.authenticatorData"
      ),
      "signature": try ServerVerifyFields.requiredString(
        response,
        key: "signature",
        path: "$.response.signature"
      ),
    ]
    try ServerVerifyFields.copyOptionalString(
      from: response,
      key: "userHandle",
      path: "$.response.userHandle",
      into: &allowed,
      omitNull: true
    )
    return allowed
  }

  private func copyAlgorithm(
    from response: [String: Any],
    into allowed: inout [String: Any]
  ) throws {
    guard
      let algorithm = try ServerVerifyFields.optionalInteger(
        response,
        key: "publicKeyAlgorithm",
        path: "$.response.publicKeyAlgorithm"
      )
    else { return }
    guard algorithm == -7 || algorithm == -8 else {
      throw ServerVerifyPayloadError.invalidField("$.response.publicKeyAlgorithm")
    }
    allowed["publicKeyAlgorithm"] = algorithm
  }

  private func copyTransports(
    from response: [String: Any],
    into allowed: inout [String: Any]
  ) throws {
    guard let rawTransports = response["transports"] else { return }
    guard let transports = rawTransports as? [Any] else {
      throw ServerVerifyPayloadError.invalidField("$.response.transports")
    }
    allowed["transports"] = try transports.enumerated().map { index, value in
      guard let transport = value as? String,
        Self.allowedTransports.contains(transport)
      else {
        throw ServerVerifyPayloadError.invalidField("$.response.transports[\(index)]")
      }
      return transport
    }
  }
}
