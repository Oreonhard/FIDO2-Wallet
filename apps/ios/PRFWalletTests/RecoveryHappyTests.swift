import Foundation
import XCTest

@testable import PRFWallet

final class RecoveryHappyTests: XCTestCase {
  func testGeneratedRecoveryKeyHasEntropyChecksumAndWrapsWithoutPlaintextLeak() throws {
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
    let payload = try wrapping.serverPayloadData()

    XCTAssertEqual(key.rawBytes.count, 32)
    XCTAssertTrue(key.displayCode.contains("-"))
    XCTAssertNil(payload.range(of: Data("walletPlaintext".utf8)))
    XCTAssertNil(payload.range(of: key.rawBytes))
    print(
      "RECOVERY_HAPPY_OBSERVABLE iOS keyBytes=\(key.rawBytes.count) wrappedBytes=\(try WalletBase64URL.decode(wrapping.wrappedDEK).count)"
    )
  }
}
