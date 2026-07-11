import Foundation

public enum WalletServerPayloadEncoder {
  public static func encodeJSONObject(_ object: [String: Any]) throws -> Data {
    try ServerVerifyInputGuard.validateSecrets(in: object)
    let data: Data
    do {
      data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    } catch {
      throw ServerVerifyPayloadError.invalidJSON
    }
    try ServerVerifyInputGuard.validateSecrets(in: try ServerVerifyInputGuard.parse(data))
    return data
  }
}
