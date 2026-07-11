import CoreFoundation
import Foundation

enum ServerVerifyFields {
  static func requiredObject(
    _ source: [String: Any],
    key: String,
    path: String
  ) throws -> [String: Any] {
    guard let value = source[key] as? [String: Any] else {
      throw ServerVerifyPayloadError.invalidField(path)
    }
    return value
  }

  static func requiredString(
    _ source: [String: Any],
    key: String,
    path: String
  ) throws -> String {
    guard let value = source[key] as? String, !value.isEmpty else {
      throw ServerVerifyPayloadError.invalidField(path)
    }
    return value
  }

  static func optionalString(
    _ source: [String: Any],
    key: String,
    path: String,
    omitNull: Bool = false
  ) throws -> String? {
    guard let rawValue = source[key] else { return nil }
    if omitNull, rawValue is NSNull { return nil }
    guard let value = rawValue as? String, !value.isEmpty else {
      throw ServerVerifyPayloadError.invalidField(path)
    }
    return value
  }

  static func copyOptionalString(
    from source: [String: Any],
    key: String,
    path: String,
    into destination: inout [String: Any],
    omitNull: Bool = false
  ) throws {
    if let value = try optionalString(source, key: key, path: path, omitNull: omitNull) {
      destination[key] = value
    }
  }

  static func copyOptionalBoolean(
    from source: [String: Any],
    key: String,
    path: String,
    into destination: inout [String: Any]
  ) throws {
    guard let rawValue = source[key] else { return }
    guard let number = rawValue as? NSNumber,
      CFGetTypeID(number) == CFBooleanGetTypeID()
    else {
      throw ServerVerifyPayloadError.invalidField(path)
    }
    destination[key] = number.boolValue
  }

  static func optionalInteger(
    _ source: [String: Any],
    key: String,
    path: String
  ) throws -> Int? {
    guard let rawValue = source[key] else { return nil }
    guard let number = rawValue as? NSNumber,
      CFGetTypeID(number) != CFBooleanGetTypeID(),
      !CFNumberIsFloatType(number)
    else {
      throw ServerVerifyPayloadError.invalidField(path)
    }
    let int64Value = number.int64Value
    guard number.compare(NSNumber(value: int64Value)) == .orderedSame,
      let value = Int(exactly: int64Value)
    else {
      throw ServerVerifyPayloadError.invalidField(path)
    }
    return value
  }
}
