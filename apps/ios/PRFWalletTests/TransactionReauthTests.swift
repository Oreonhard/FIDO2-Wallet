import Foundation
import XCTest

@testable import PRFWallet

final class TransactionReauthTests: XCTestCase {
  func testNormalRiskUsesValidSessionWithoutFreshReauth() async throws {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 1_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x11, count: 17),
      walletDEK: Data(repeating: 0x22, count: 32),
      ttl: 30,
      clock: clock
    )
    let recorder = TransactionEventRecorder()
    let service = TransactionReauthService(
      displaySummary: { summary in await recorder.record("summary:\(summary.displayText)") },
      freshReauth: { _ in
        await recorder.record("unexpected_fresh_reauth")
        throw TransactionReauthError.authenticationFailed
      }
    )

    let decision = try await service.authorize(
      TransactionAuthorizationRequest(
        risk: .normal,
        summary: TransactionSummary(displayText: "Pay 10 USD to merchant")
      ),
      session: session
    )

    XCTAssertEqual(
      decision,
      TransactionAuthorizationDecision.sessionAccepted(plaintextLength: 17, dekLength: 32)
    )
    let events = await recorder.events
    XCTAssertEqual(events, ["summary:Pay 10 USD to merchant"])
  }

  func testHighRiskDisplaysSummaryBeforeFreshUVAndSameCeremonyPRFGate() async throws {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 2_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x33, count: 19),
      walletDEK: Data(repeating: 0x44, count: 32),
      ttl: 30,
      clock: clock
    )
    let recorder = TransactionEventRecorder()
    let service = TransactionReauthService(
      displaySummary: { summary in await recorder.record("summary:\(summary.displayText)") },
      freshReauth: { summary in
        let events = await recorder.events
        XCTAssertEqual(events, ["summary:\(summary.displayText)"])
        await recorder.record("fresh_uv_prf")
        return TransactionFreshReauthResult(
          credentialID: "cred_high_risk",
          prfInput: Data(repeating: 0x55, count: 32),
          localPRFOutput: Data(repeating: 0x66, count: 32),
          userVerified: true
        )
      }
    )

    let decision = try await service.authorize(
      TransactionAuthorizationRequest(
        risk: .high,
        summary: TransactionSummary(displayText: "Wire 5000 USD to vendor")
      ),
      session: session
    )

    XCTAssertEqual(
      decision,
      TransactionAuthorizationDecision.freshReauthAccepted(
        credentialID: "cred_high_risk",
        plaintextLength: 19,
        dekLength: 32,
        prfInputLength: 32,
        prfOutputLength: 32,
        prfPurpose: .unlockGate
      )
    )
    let events = await recorder.events
    XCTAssertEqual(events, ["summary:Wire 5000 USD to vendor", "fresh_uv_prf"])
    print(
      "TODO16_TRANSACTION_OBSERVABLE iOS events=summary,fresh_uv_prf plaintextBytes=19 dekBytes=32 prfInputBytes=32 prfOutputBytes=32 prfPurpose=unlock_gate"
    )
  }

  func testCancellationClearsSensitiveMaterialAndReturnsTypedError() async {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 3_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x77, count: 23),
      walletDEK: Data(repeating: 0x88, count: 32),
      ttl: 30,
      clock: clock
    )
    let recorder = TransactionEventRecorder()
    let service = TransactionReauthService(
      displaySummary: { _ in await recorder.record("summary") },
      freshReauth: { _ in
        await recorder.record("cancelled_uv")
        throw TransactionReauthError.userCancelled
      }
    )

    do {
      _ = try await service.authorize(
        TransactionAuthorizationRequest(
          risk: .high,
          summary: TransactionSummary(displayText: "Wire 9000 USD")
        ),
        session: session
      )
      XCTFail("high-risk cancellation must fail")
    } catch let error as TransactionReauthError {
      XCTAssertEqual(error, .userCancelled)
    } catch {
      XCTFail("unexpected error: \(error)")
    }

    XCTAssertTrue(session.plaintextIsZeroized)
    XCTAssertTrue(session.dekIsZeroized)
    let events = await recorder.events
    XCTAssertEqual(events, ["summary", "cancelled_uv"])
  }

  func testEmptySummaryIsRejectedBeforeDisplayOrBiometric() async {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 3_500))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x91, count: 21),
      walletDEK: Data(repeating: 0x92, count: 32),
      ttl: 30,
      clock: clock
    )
    let recorder = TransactionEventRecorder()
    let service = TransactionReauthService(
      displaySummary: { _ in await recorder.record("summary") },
      freshReauth: { _ in
        await recorder.record("fresh_uv_prf")
        throw TransactionReauthError.authenticationFailed
      }
    )

    do {
      _ = try await service.authorize(
        TransactionAuthorizationRequest(
          risk: .high,
          summary: TransactionSummary(displayText: " \n\t ")
        ),
        session: session
      )
      XCTFail("empty summary must not reach display or biometric")
    } catch let error as TransactionReauthError {
      XCTAssertEqual(error, .invalidSummary)
    } catch {
      XCTFail("unexpected error: \(error)")
    }

    let events = await recorder.events
    XCTAssertEqual(events, [])
    XCTAssertFalse(session.plaintextIsZeroized)
    XCTAssertFalse(session.dekIsZeroized)
  }

  func testSensitiveBufferZeroizeReportsBinaryStateWithoutByteDisclosure() {
    let buffer = SensitiveBuffer(Data(repeating: 0xAB, count: 32))

    XCTAssertEqual(buffer.length, 32)
    XCTAssertFalse(buffer.isZeroized)

    buffer.zeroize()

    XCTAssertTrue(buffer.isZeroized)
    print("TODO16_BUFFER_OBSERVABLE iOS length=32 zeroized=true")
  }
}

final class TestWalletSessionClock: WalletSessionClock, @unchecked Sendable {
  // Sendable invariant: the test clock's mutable date is only read or advanced under lock.
  private let lock = NSLock()
  private var current: Date

  init(now: Date) {
    current = now
  }

  func now() -> Date {
    lock.lock()
    defer { lock.unlock() }
    return current
  }

  func advance(by interval: TimeInterval) {
    lock.lock()
    defer { lock.unlock() }
    current = current.addingTimeInterval(interval)
  }
}

actor TransactionEventRecorder {
  private var recorded: [String] = []

  var events: [String] { recorded }

  func record(_ event: String) {
    recorded.append(event)
  }
}
