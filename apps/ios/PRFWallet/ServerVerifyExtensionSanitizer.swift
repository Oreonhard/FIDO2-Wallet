import Foundation

enum ServerVerifyExtensionSanitizer {
  static func sanitize(_ credential: [String: Any]) throws -> [String: Any]? {
    guard credential["clientExtensionResults"] != nil else { return nil }
    let extensions = try ServerVerifyFields.requiredObject(
      credential,
      key: "clientExtensionResults",
      path: "$.clientExtensionResults"
    )
    var allowed: [String: Any] = [:]
    try ServerVerifyFields.copyOptionalBoolean(
      from: extensions,
      key: "appid",
      path: "$.clientExtensionResults.appid",
      into: &allowed
    )
    try ServerVerifyFields.copyOptionalBoolean(
      from: extensions,
      key: "appidExclude",
      path: "$.clientExtensionResults.appidExclude",
      into: &allowed
    )
    try ServerVerifyFields.copyOptionalBoolean(
      from: extensions,
      key: "hmacCreateSecret",
      path: "$.clientExtensionResults.hmacCreateSecret",
      into: &allowed
    )
    if let credProps = try booleanObject(
      extensions,
      key: "credProps",
      allowedKeys: ["rk"],
      path: "$.clientExtensionResults.credProps"
    ) {
      allowed["credProps"] = credProps
    }
    if let largeBlob = try booleanObject(
      extensions,
      key: "largeBlob",
      allowedKeys: ["supported", "written"],
      path: "$.clientExtensionResults.largeBlob"
    ) {
      allowed["largeBlob"] = largeBlob
    }
    if let prf = try booleanObject(
      extensions,
      key: "prf",
      allowedKeys: ["enabled"],
      path: "$.clientExtensionResults.prf"
    ) {
      allowed["prf"] = prf
    }
    return allowed
  }

  private static func booleanObject(
    _ parent: [String: Any],
    key: String,
    allowedKeys: [String],
    path: String
  ) throws -> [String: Any]? {
    guard parent[key] != nil else { return nil }
    let nested = try ServerVerifyFields.requiredObject(parent, key: key, path: path)
    var allowed: [String: Any] = [:]
    for allowedKey in allowedKeys {
      try ServerVerifyFields.copyOptionalBoolean(
        from: nested,
        key: allowedKey,
        path: "\(path).\(allowedKey)",
        into: &allowed
      )
    }
    return allowed
  }
}
