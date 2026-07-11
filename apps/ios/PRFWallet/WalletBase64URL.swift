import Foundation

public enum WalletBase64URLError: Error, Equatable, Sendable {
  case invalidEncoding
}

public enum WalletBase64URL {
  public static func encode(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  public static func decode(_ encoded: String) throws -> Data {
    guard !encoded.contains("=") else {
      throw WalletBase64URLError.invalidEncoding
    }
    let base64 =
      encoded
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    let padded = base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4)
    guard let data = Data(base64Encoded: padded), encode(data) == encoded else {
      throw WalletBase64URLError.invalidEncoding
    }
    return data
  }
}
