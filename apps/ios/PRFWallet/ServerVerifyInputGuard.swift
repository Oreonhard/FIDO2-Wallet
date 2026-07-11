import Foundation

enum ServerVerifyInputGuard {
  private static let forbiddenSecretKeys: Set<String> = [
    "prfoutput", "rawprfoutput", "kek", "walletkek", "walletdek", "plaintext",
    "walletplaintext", "seed", "seedphrase", "recoverysecret", "recoveryseed",
  ]

  static func parse(_ data: Data) throws -> [String: Any] {
    try StrictJSONObjectParser.parse(data)
  }

  static func validateSecrets(in value: Any) throws {
    var visitedNodes = 0
    try scan(value, path: "$", depth: 1, visitedNodes: &visitedNodes)
  }

  private static func scan(
    _ value: Any,
    path: String,
    depth: Int,
    visitedNodes: inout Int
  ) throws {
    visitedNodes += 1
    guard depth <= 32, visitedNodes <= 4_096 else {
      throw ServerVerifyPayloadError.requestTooComplex
    }
    if let object = value as? [String: Any] {
      for (key, child) in object {
        let childPath = "\(path).\(key)"
        if isForbiddenSecretKey(key) {
          throw ServerVerifyPayloadError.forbiddenLocalSecret(childPath)
        }
        try scan(child, path: childPath, depth: depth + 1, visitedNodes: &visitedNodes)
      }
      return
    }
    if let array = value as? [Any] {
      for (index, child) in array.enumerated() {
        try scan(child, path: "\(path)[\(index)]", depth: depth + 1, visitedNodes: &visitedNodes)
      }
    }
  }

  private static func isForbiddenSecretKey(_ key: String) -> Bool {
    let normalized =
      key
      .components(separatedBy: CharacterSet.alphanumerics.inverted)
      .joined()
      .lowercased(with: Locale(identifier: "en_US_POSIX"))
    return forbiddenSecretKeys.contains(normalized)
      || normalized.contains("prfoutput")
      || normalized.hasPrefix("rawprf")
      || normalized.hasPrefix("kek")
      || normalized.hasSuffix("kek")
      || normalized.contains("walletdek")
      || normalized.contains("plaintext")
      || normalized.hasPrefix("seedphrase")
      || normalized.hasPrefix("seedwords")
      || normalized.contains("recoverysecret")
      || normalized.hasPrefix("recoveryseed")
  }
}
