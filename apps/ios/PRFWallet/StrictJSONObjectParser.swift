import Foundation

enum StrictJSONObjectParser {
  static func parse(_ data: Data) throws -> [String: Any] {
    var validator = DuplicateKeyJSONValidator(bytes: Array(data))
    try validator.validate()
    let parsed: Any
    do {
      parsed = try JSONSerialization.jsonObject(with: data)
    } catch {
      throw ServerVerifyPayloadError.invalidJSON
    }
    guard let object = parsed as? [String: Any] else {
      throw ServerVerifyPayloadError.invalidField("$")
    }
    return object
  }
}

private struct DuplicateKeyJSONValidator {
  private let bytes: [UInt8]
  private var index = 0
  private var visitedNodes = 0

  init(bytes: [UInt8]) {
    self.bytes = bytes
  }

  mutating func validate() throws {
    try parseValue(depth: 1)
    skipWhitespace()
    guard index == bytes.count else { throw ServerVerifyPayloadError.invalidJSON }
  }

  private mutating func parseValue(depth: Int) throws {
    skipWhitespace()
    visitedNodes += 1
    guard depth <= 64, visitedNodes <= 8_192, index < bytes.count else {
      throw ServerVerifyPayloadError.invalidJSON
    }
    switch bytes[index] {
    case 0x7B:
      try parseObject(depth: depth)
    case 0x5B:
      try parseArray(depth: depth)
    case 0x22:
      _ = try parseString()
    default:
      try parsePrimitive()
    }
  }

  private mutating func parseObject(depth: Int) throws {
    index += 1
    skipWhitespace()
    if consume(0x7D) { return }
    var keys = Set<String>()
    while true {
      skipWhitespace()
      let key = try parseString()
      guard keys.insert(key).inserted else { throw ServerVerifyPayloadError.invalidJSON }
      skipWhitespace()
      try expect(0x3A)
      try parseValue(depth: depth + 1)
      skipWhitespace()
      if consume(0x7D) { return }
      try expect(0x2C)
    }
  }

  private mutating func parseArray(depth: Int) throws {
    index += 1
    skipWhitespace()
    if consume(0x5D) { return }
    while true {
      try parseValue(depth: depth + 1)
      skipWhitespace()
      if consume(0x5D) { return }
      try expect(0x2C)
    }
  }

  private mutating func parseString() throws -> String {
    guard index < bytes.count, bytes[index] == 0x22 else {
      throw ServerVerifyPayloadError.invalidJSON
    }
    let start = index
    index += 1
    while index < bytes.count {
      let byte = bytes[index]
      if byte == 0x22 {
        index += 1
        let token = Data(bytes[start..<index])
        guard
          let decoded = try? JSONSerialization.jsonObject(
            with: token,
            options: [.fragmentsAllowed]
          ) as? String
        else {
          throw ServerVerifyPayloadError.invalidJSON
        }
        return decoded
      }
      if byte == 0x5C {
        try consumeEscape()
      } else {
        guard byte >= 0x20 else { throw ServerVerifyPayloadError.invalidJSON }
        index += 1
      }
    }
    throw ServerVerifyPayloadError.invalidJSON
  }

  private mutating func consumeEscape() throws {
    index += 1
    guard index < bytes.count else { throw ServerVerifyPayloadError.invalidJSON }
    let escape = bytes[index]
    if escape == 0x75 {
      index += 1
      for _ in 0..<4 {
        guard index < bytes.count, isHex(bytes[index]) else {
          throw ServerVerifyPayloadError.invalidJSON
        }
        index += 1
      }
      return
    }
    guard [0x22, 0x2F, 0x5C, 0x62, 0x66, 0x6E, 0x72, 0x74].contains(escape) else {
      throw ServerVerifyPayloadError.invalidJSON
    }
    index += 1
  }

  private mutating func parsePrimitive() throws {
    let start = index
    while index < bytes.count, !isDelimiter(bytes[index]) { index += 1 }
    guard index > start else { throw ServerVerifyPayloadError.invalidJSON }
  }

  private mutating func expect(_ byte: UInt8) throws {
    guard consume(byte) else { throw ServerVerifyPayloadError.invalidJSON }
  }

  private mutating func consume(_ byte: UInt8) -> Bool {
    guard index < bytes.count, bytes[index] == byte else { return false }
    index += 1
    return true
  }

  private mutating func skipWhitespace() {
    while index < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[index]) { index += 1 }
  }

  private func isDelimiter(_ byte: UInt8) -> Bool {
    [0x20, 0x09, 0x0A, 0x0D, 0x2C, 0x5D, 0x7D].contains(byte)
  }

  private func isHex(_ byte: UInt8) -> Bool {
    (0x30...0x39).contains(byte) || (0x41...0x46).contains(byte) || (0x61...0x66).contains(byte)
  }
}
