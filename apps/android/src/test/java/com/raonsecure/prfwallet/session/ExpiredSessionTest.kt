package com.raonsecure.prfwallet.session

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ExpiredSessionTest {
  @Test
  fun shortFakeClockTtlDeniesUseAndZeroizesPlaintext() = runTest {
    val clock = FakeWalletSessionClock(10_000)
    val session = WalletUnlockSession.create("wallet_01", SECRET, issuedAtMillis = 10_000, ttlMillis = 25)
    val service = normalService(clock)
    clock.advanceMillis(25)

    val error = captureError { service.authorize(transaction(), session) }

    assertEquals(TransactionReauthErrorCode.SESSION_EXPIRED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun repeatedBackgroundCleanupIsIdempotentAndDeniesLaterUse() = runTest {
    val clock = FakeWalletSessionClock(20_000)
    val session = WalletUnlockSession.create("wallet_01", SECRET, issuedAtMillis = 20_000, ttlMillis = 250)
    val service = normalService(clock)

    session.handleAppBackgrounded()
    session.handleAppBackgrounded()
    val error = captureError { service.authorize(transaction(), session) }

    assertEquals(TransactionReauthErrorCode.SESSION_BACKGROUNDED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  private fun normalService(clock: FakeWalletSessionClock): TransactionReauthService =
    TransactionReauthService(
      clock = clock,
      summaryCallback = {},
      freshUvPrfHook = { error("normal risk must not call fresh UV/PRF") },
    )

  private fun transaction(): TransactionReauthRequest =
    TransactionReauthRequest(
      walletId = "wallet_01",
      transactionId = "tx_expired",
      risk = TransactionRisk.NORMAL,
      summary = TransactionSummary(displayText = "Send 10 USDC to merchant"),
    )

  private suspend fun captureError(block: suspend () -> Unit): TransactionReauthException =
    try {
      block()
      throw AssertionError("expected TransactionReauthException")
    } catch (error: TransactionReauthException) {
      error
    }

  private companion object {
    val SECRET = "expired-wallet-plaintext".encodeToByteArray()
  }
}

internal class FakeWalletSessionClock(startMillis: Long) : WalletSessionClock {
  private var nowMillis = startMillis

  override fun nowMillis(): Long = nowMillis

  fun advanceMillis(deltaMillis: Long) {
    nowMillis += deltaMillis
  }
}
