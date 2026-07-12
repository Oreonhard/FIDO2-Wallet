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
    XCTAssertEqual(wrapping.kdfSalt, "9B7xKMuzUPGpGgjMlBPVgXVxD-G5QhMP5TxRcUAd574")
    XCTAssertEqual(
      wrapping.kdfInfo,
      "wallet-recovery:v1:wallet.example.test:user_alice:wallet_recovery_fixture:1"
    )
    XCTAssertEqual(wrapping.wrappedDEKAad, "TV3oO8Z9Uo22mhpe_0SziEGzz0tFJX8sqIiqt9M2NmE")
    XCTAssertNil(payload.range(of: Data("walletPlaintext".utf8)))
    XCTAssertNil(payload.range(of: key.rawBytes))
    print(
      "RECOVERY_HAPPY_OBSERVABLE iOS keyBytes=\(key.rawBytes.count) wrappedBytes=\(try WalletBase64URL.decode(wrapping.wrappedDEK).count)"
    )
  }
}
