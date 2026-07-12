import Foundation
import XCTest

@testable import PRFWallet

final class RecoveryWrongKeyTests: XCTestCase {
  func testWrongRecoveryKeyFailsAeadBeforePlaintextRelease() throws {
    let service = RecoveryKeyService(
      randomSource: SequenceRecoveryRandomSource(values: [
        Data(repeating: 0x11, count: 32),
        Data(repeating: 0x22, count: 12),
      ])
    )
    let key = try service.generateRecoveryKey()
    let wrapping = try service.wrap(
      walletDEK: Data(repeating: 0x33, count: 32),
      key: key,
      context: RecoveryWrappingContext.fixture
    )
    let wrongKey = RecoveryKey(rawBytes: Data(repeating: 0x44, count: 32))

    XCTAssertThrowsError(
      try service.unwrap(wrapping: wrapping, key: wrongKey, context: RecoveryWrappingContext.fixture)
    )
  }
}

final class SequenceRecoveryRandomSource: RecoveryRandomSource, @unchecked Sendable {
  private let values: [Data]
  private let lock = NSLock()
  private var index = 0

  init(values: [Data]) {
    self.values = values
  }

  func randomData(byteCount: Int) throws -> Data {
    lock.lock()
    defer { lock.unlock() }
    guard index < values.count, values[index].count == byteCount else {
      throw WalletCreateUnlockError.invalidRandomLength
    }
    let value = values[index]
    index += 1
    return value
  }
}

extension RecoveryWrappingContext {
  static let fixture = RecoveryWrappingContext(
    rpID: "wallet.example.test",
    userID: "user_alice",
    walletID: "wallet_recovery_fixture",
    walletVersion: 1,
    dekID: "dek_recovery",
    recoveryKeyID: "recovery_primary",
    wrappingVersion: 1
  )
}
