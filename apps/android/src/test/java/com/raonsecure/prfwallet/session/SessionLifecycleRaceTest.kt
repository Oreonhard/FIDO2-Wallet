package com.raonsecure.prfwallet.session

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionLifecycleRaceTest {
  @Test
  fun summaryCallbackBackgroundedBeforeReturnDeniesAndZeroizesPlaintext() = runTest {
    val clock = FakeWalletSessionClock(10_000)
    val session = session(clock)
    val service = service(
      clock = clock,
      summaryCallback = { session.handleAppBackgrounded() },
    )

    val error = captureReauthError { service.authorize(transaction(TransactionRisk.NORMAL), session) }

    assertEquals(TransactionReauthErrorCode.SESSION_BACKGROUNDED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun summaryCallbackTtlExpiryBeforeReturnDeniesAndZeroizesPlaintext() = runTest {
    val clock = FakeWalletSessionClock(20_000)
    val session = session(clock)
    val service = service(
      clock = clock,
      summaryCallback = { clock.advanceMillis(TTL_MILLIS) },
    )

    val error = captureReauthError { service.authorize(transaction(TransactionRisk.NORMAL), session) }

    assertEquals(TransactionReauthErrorCode.SESSION_EXPIRED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun freshUvPrfHookBackgroundedBeforeReturnDeniesAndZeroizesPlaintext() = runTest {
    val clock = FakeWalletSessionClock(30_000)
    val session = session(clock)
    val service = service(
      clock = clock,
      freshUvPrfHook = {
        session.handleAppBackgrounded()
        TransactionReauthResult.Verified
      },
    )

    val error = captureReauthError { service.authorize(transaction(TransactionRisk.HIGH), session) }

    assertEquals(TransactionReauthErrorCode.SESSION_BACKGROUNDED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun freshUvPrfHookTtlExpiryBeforeReturnDeniesAndZeroizesPlaintext() = runTest {
    val clock = FakeWalletSessionClock(40_000)
    val session = session(clock)
    val service = service(
      clock = clock,
      freshUvPrfHook = {
        clock.advanceMillis(TTL_MILLIS)
        TransactionReauthResult.Verified
      },
    )

    val error = captureReauthError { service.authorize(transaction(TransactionRisk.HIGH), session) }

    assertEquals(TransactionReauthErrorCode.SESSION_EXPIRED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun freshUvPrfHookExceptionClearsPlaintextAndRethrowsOriginalError() = runTest {
    val clock = FakeWalletSessionClock(50_000)
    val session = session(clock)
    val expected = IllegalStateException("provider failed")
    val service = service(clock = clock, freshUvPrfHook = { throw expected })

    val error = captureIllegalStateError { service.authorize(transaction(TransactionRisk.HIGH), session) }

    assertSame(expected, error)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun freshUvPrfHookCancellationClearsPlaintextAndReturnsTypedCancelled() = runTest {
    val clock = FakeWalletSessionClock(60_000)
    val session = session(clock)
    val service = service(clock = clock, freshUvPrfHook = { throw CancellationException("dismissed") })

    val error = captureReauthError { service.authorize(transaction(TransactionRisk.HIGH), session) }

    assertEquals(TransactionReauthErrorCode.CANCELLED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun concurrentBackgroundDuringSummaryCallbackDeniesBeforeAuthorization() = runTest {
    val clock = FakeWalletSessionClock(70_000)
    val session = session(clock)
    val backgroundFinished = CountDownLatch(1)
    val service = service(
      clock = clock,
      summaryCallback = {
        val thread = Thread {
          session.handleAppBackgrounded()
          backgroundFinished.countDown()
        }
        thread.start()
        assertTrue(backgroundFinished.await(2, TimeUnit.SECONDS))
      },
    )

    val error = captureReauthError { service.authorize(transaction(TransactionRisk.NORMAL), session) }

    assertEquals(TransactionReauthErrorCode.SESSION_BACKGROUNDED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  private fun service(
    clock: FakeWalletSessionClock,
    summaryCallback: (TransactionSummary) -> Unit = {},
    freshUvPrfHook: suspend (SameCeremonyPrfRequest) -> TransactionReauthResult = {
      error("normal risk must not call fresh UV/PRF")
    },
  ): TransactionReauthService =
    TransactionReauthService(
      clock = clock,
      summaryCallback = summaryCallback,
      freshUvPrfHook = freshUvPrfHook,
    )

  private fun session(clock: FakeWalletSessionClock): WalletUnlockSession =
    WalletUnlockSession.create("wallet_01", SECRET, clock.nowMillis(), TTL_MILLIS)

  private fun transaction(risk: TransactionRisk): TransactionReauthRequest =
    TransactionReauthRequest(
      walletId = "wallet_01",
      transactionId = "tx_race",
      risk = risk,
      summary = TransactionSummary(displayText = "Send 10 USDC to merchant"),
    )

  private suspend fun captureReauthError(block: suspend () -> Unit): TransactionReauthException =
    try {
      block()
      throw AssertionError("expected TransactionReauthException")
    } catch (error: TransactionReauthException) {
      error
    }

  private suspend fun captureIllegalStateError(block: suspend () -> Unit): IllegalStateException =
    try {
      block()
      throw AssertionError("expected IllegalStateException")
    } catch (error: IllegalStateException) {
      error
    }

  private companion object {
    const val TTL_MILLIS = 250L
    val SECRET = "race-wallet-plaintext".encodeToByteArray()
  }
}
