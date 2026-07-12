import Foundation
import XCTest

@testable import PRFWallet

final class ExpiredSessionTests: XCTestCase {
  func testExpiredSessionBlocksTransactionUseAndClearsBuffers() async {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 4_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x10, count: 29),
      walletDEK: Data(repeating: 0x20, count: 32),
      ttl: 5,
      clock: clock
    )
    let service = TransactionReauthService(
      displaySummary: { _ in },
      freshReauth: { _ in
        throw TransactionReauthError.authenticationFailed
      }
    )

    clock.advance(by: 5)

    do {
      _ = try await service.authorize(
        TransactionAuthorizationRequest(
          risk: .normal,
          summary: TransactionSummary(displayText: "Pay 15 USD")
        ),
        session: session
      )
      XCTFail("expired session must not authorize transaction use")
    } catch let error as TransactionReauthError {
      XCTAssertEqual(error, .sessionExpired)
    } catch {
      XCTFail("unexpected error: \(error)")
    }

    XCTAssertTrue(session.plaintextIsZeroized)
    XCTAssertTrue(session.dekIsZeroized)
    print(
      "TODO16_EXPIRED_OBSERVABLE iOS scenario=ttl_expired plaintextBytes=29 dekBytes=32 plaintextZeroized=true dekZeroized=true authorized=false"
    )
  }

  func testBackgroundCleanupIsIdempotentAndBlocksSigning() async {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 5_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x30, count: 31),
      walletDEK: Data(repeating: 0x40, count: 32),
      ttl: 60,
      clock: clock
    )
    let service = TransactionReauthService(
      displaySummary: { _ in },
      freshReauth: { _ in
        throw TransactionReauthError.authenticationFailed
      }
    )

    session.handleDidEnterBackground()
    session.handleDidEnterBackground()

    do {
      _ = try await service.authorize(
        TransactionAuthorizationRequest(
          risk: .normal,
          summary: TransactionSummary(displayText: "Sign transfer")
        ),
        session: session
      )
      XCTFail("backgrounded session must not authorize signing")
    } catch let error as TransactionReauthError {
      XCTAssertEqual(error, .sessionUnavailable)
    } catch {
      XCTFail("unexpected error: \(error)")
    }

    XCTAssertTrue(session.plaintextIsZeroized)
    XCTAssertTrue(session.dekIsZeroized)
    print(
      "TODO16_EXPIRED_OBSERVABLE iOS scenario=backgrounded repeatedBackground=true plaintextBytes=31 dekBytes=32 plaintextZeroized=true dekZeroized=true authorized=false"
    )
  }

  func testBackgroundDuringSummaryDisplayBlocksNormalAuthorizationAndClearsBuffers() async {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 6_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x50, count: 27),
      walletDEK: Data(repeating: 0x60, count: 32),
      ttl: 60,
      clock: clock
    )
    let service = TransactionReauthService(
      displaySummary: { _ in session.handleDidEnterBackground() },
      freshReauth: { _ in
        throw TransactionReauthError.authenticationFailed
      }
    )

    do {
      _ = try await service.authorize(
        TransactionAuthorizationRequest(
          risk: .normal,
          summary: TransactionSummary(displayText: "Pay 20 USD")
        ),
        session: session
      )
      XCTFail("background during summary display must not authorize normal transaction")
    } catch let error as TransactionReauthError {
      XCTAssertEqual(error, .sessionUnavailable)
    } catch {
      XCTFail("unexpected error: \(error)")
    }

    XCTAssertTrue(session.plaintextIsZeroized)
    XCTAssertTrue(session.dekIsZeroized)
  }

  func testExpiryDuringSummaryDisplayBlocksNormalAuthorizationAndClearsBuffers() async {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 7_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x70, count: 25),
      walletDEK: Data(repeating: 0x80, count: 32),
      ttl: 5,
      clock: clock
    )
    let service = TransactionReauthService(
      displaySummary: { _ in clock.advance(by: 5) },
      freshReauth: { _ in
        throw TransactionReauthError.authenticationFailed
      }
    )

    do {
      _ = try await service.authorize(
        TransactionAuthorizationRequest(
          risk: .normal,
          summary: TransactionSummary(displayText: "Pay 25 USD")
        ),
        session: session
      )
      XCTFail("expiry during summary display must not authorize normal transaction")
    } catch let error as TransactionReauthError {
      XCTAssertEqual(error, .sessionExpired)
    } catch {
      XCTFail("unexpected error: \(error)")
    }

    XCTAssertTrue(session.plaintextIsZeroized)
    XCTAssertTrue(session.dekIsZeroized)
  }

  func testBackgroundDuringFreshReauthBlocksHighRiskAuthorizationAndClearsBuffers() async {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 8_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0x90, count: 23),
      walletDEK: Data(repeating: 0xA0, count: 32),
      ttl: 60,
      clock: clock
    )
    let service = TransactionReauthService(
      displaySummary: { _ in },
      freshReauth: { _ in
        session.handleDidEnterBackground()
        return TransactionFreshReauthResult(
          credentialID: "cred_backgrounded",
          prfInput: Data(repeating: 0xB0, count: 32),
          localPRFOutput: Data(repeating: 0xC0, count: 32),
          userVerified: true
        )
      }
    )

    do {
      _ = try await service.authorize(
        TransactionAuthorizationRequest(
          risk: .high,
          summary: TransactionSummary(displayText: "Wire 10000 USD")
        ),
        session: session
      )
      XCTFail("background during fresh reauth must not authorize high-risk transaction")
    } catch let error as TransactionReauthError {
      XCTAssertEqual(error, .sessionUnavailable)
    } catch {
      XCTFail("unexpected error: \(error)")
    }

    XCTAssertTrue(session.plaintextIsZeroized)
    XCTAssertTrue(session.dekIsZeroized)
  }

  func testExpiryDuringFreshReauthBlocksHighRiskAuthorizationAndClearsBuffers() async {
    let clock = TestWalletSessionClock(now: Date(timeIntervalSince1970: 9_000))
    let session = WalletUnlockSession(
      plaintext: Data(repeating: 0xD0, count: 21),
      walletDEK: Data(repeating: 0xE0, count: 32),
      ttl: 5,
      clock: clock
    )
    let service = TransactionReauthService(
      displaySummary: { _ in },
      freshReauth: { _ in
        clock.advance(by: 5)
        return TransactionFreshReauthResult(
          credentialID: "cred_expired",
          prfInput: Data(repeating: 0xF0, count: 32),
          localPRFOutput: Data(repeating: 0xA1, count: 32),
          userVerified: true
        )
      }
    )

    do {
      _ = try await service.authorize(
        TransactionAuthorizationRequest(
          risk: .high,
          summary: TransactionSummary(displayText: "Wire 12000 USD")
        ),
        session: session
      )
      XCTFail("expiry during fresh reauth must not authorize high-risk transaction")
    } catch let error as TransactionReauthError {
      XCTAssertEqual(error, .sessionExpired)
    } catch {
      XCTFail("unexpected error: \(error)")
    }

    XCTAssertTrue(session.plaintextIsZeroized)
    XCTAssertTrue(session.dekIsZeroized)
  }
}
