import Foundation

enum DekRotationSensitiveMaterial: Equatable, Sendable {
  case walletDEK
  case blobNonce
  case credentialPRFOutput(credentialID: String)
  case credentialWrappingNonce(credentialID: String)
}

public final class SensitiveBuffer: @unchecked Sendable {
  // Sendable invariant: every mutable field in this reference type is accessed under lock.
  private let lock = NSLock()
  private var bytes: [UInt8]
  private var zeroized = false

  public init(_ data: Data) {
    bytes = Array(data)
  }

  deinit {
    zeroize()
  }

  public var length: Int {
    lock.lock()
    defer { lock.unlock() }
    return bytes.count
  }

  public var isZeroized: Bool {
    lock.lock()
    defer { lock.unlock() }
    return zeroized
  }

  public func zeroize() {
    lock.lock()
    defer { lock.unlock() }
    guard !zeroized else {
      return
    }
    for index in bytes.indices {
      bytes[index] = 0
    }
    zeroized = true
  }

  func withUnsafeBytes<Result>(_ body: (UnsafeRawBufferPointer) throws -> Result) rethrows
    -> Result
  {
    lock.lock()
    defer { lock.unlock() }
    return try bytes.withUnsafeBytes(body)
  }
}
