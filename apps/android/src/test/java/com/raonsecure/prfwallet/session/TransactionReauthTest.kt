package com.raonsecure.prfwallet.session

import com.raonsecure.prfwallet.passkey.AndroidWalletLocalCrypto
import com.raonsecure.prfwallet.passkey.FakePasskeyPrfProvider
import com.raonsecure.prfwallet.passkey.InMemorySecureWalletVersionStore
import com.raonsecure.prfwallet.passkey.WalletCryptoFixture
import com.raonsecure.prfwallet.passkey.createFixtureWallet
import com.raonsecure.prfwallet.passkey.unlockFixtureWallet
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TransactionReauthTest {
  @Test
  fun normalRiskValidSessionUsesExistingUnlockSessionWithoutFreshReauth() = runTest {
    val clock = FakeWalletSessionClock(1_000)
    val events = mutableListOf<String>()
    val session = WalletUnlockSession.create("wallet_01", SECRET, issuedAtMillis = 1_000, ttlMillis = 250)
    val service = TransactionReauthService(
      clock = clock,
      summaryCallback = { events += "summary:${it.displayText}" },
      freshUvPrfHook = { error("normal risk must not call fresh UV/PRF") },
    )

    val authorization = service.authorize(transaction("tx_normal", TransactionRisk.NORMAL), session)

    assertEquals(TransactionAuthorizationResult.AUTHORIZED, authorization.result)
    assertEquals(listOf("summary:Send 10 USDC to merchant"), events)
    assertFalse(session.isCleared)
  }

  @Test
  fun highRiskPresentsSummaryBeforeFreshUvPrfHookWithUnlockGatePrfWording() = runTest {
    val clock = FakeWalletSessionClock(2_000)
    val events = mutableListOf<String>()
    val session = WalletUnlockSession.create("wallet_01", SECRET, issuedAtMillis = 2_000, ttlMillis = 250)
    val service = TransactionReauthService(
      clock = clock,
      summaryCallback = { events += "summary:${it.displayText}" },
      freshUvPrfHook = {
        events += "reauth:${it.prfPurposeText}"
        TransactionReauthResult.Verified
      },
    )

    service.authorize(transaction("tx_high", TransactionRisk.HIGH), session)

    assertEquals(
      listOf("summary:Send 10 USDC to merchant", "reauth:PRF unlock gate for wallet plaintext only"),
      events,
    )
    assertFalse(events.last().contains("sign", ignoreCase = true))
    assertFalse(events.last().contains("signature", ignoreCase = true))
  }

  @Test
  fun cancellationClearsSensitiveDataAndReturnsTypedError() = runTest {
    val session = WalletUnlockSession.create("wallet_01", SECRET, issuedAtMillis = 3_000, ttlMillis = 250)
    val service = failingService(TransactionReauthResult.Cancelled)

    val error = captureError { service.authorize(transaction("tx_cancel", TransactionRisk.HIGH), session) }

    assertEquals(TransactionReauthErrorCode.CANCELLED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun authenticationFailureClearsSensitiveDataAndReturnsTypedError() = runTest {
    val session = WalletUnlockSession.create("wallet_01", SECRET, issuedAtMillis = 4_000, ttlMillis = 250)
    val service = failingService(TransactionReauthResult.AuthenticationFailed)

    val error = captureError { service.authorize(transaction("tx_auth_fail", TransactionRisk.HIGH), session) }

    assertEquals(TransactionReauthErrorCode.AUTHENTICATION_FAILED, error.code)
    assertTrue(session.isCleared)
    assertTrue(session.isZeroized)
  }

  @Test
  fun emptySummaryIsRejectedBeforeDisplayOrFreshReauth() = runTest {
    val session = WalletUnlockSession.create("wallet_01", SECRET, issuedAtMillis = 4_500, ttlMillis = 250)
    val events = mutableListOf<String>()
    val service = TransactionReauthService(
      clock = FakeWalletSessionClock(4_500),
      summaryCallback = { events += "summary" },
      freshUvPrfHook = {
        events += "reauth"
        TransactionReauthResult.Verified
      },
    )
    val request = TransactionReauthRequest(
      walletId = "wallet_01",
      transactionId = "tx_empty_summary",
      risk = TransactionRisk.HIGH,
      summary = TransactionSummary(displayText = " \n\t "),
    )

    val error = captureError { service.authorize(request, session) }

    assertEquals(TransactionReauthErrorCode.INVALID_SUMMARY, error.code)
    assertEquals(emptyList<String>(), events)
    assertFalse(session.isCleared)
  }

  @Test
  fun reauthEventNetworkJsonContainsOnlyMetadata() {
    val event = TransactionReauthEvent(
      walletId = "wallet_01",
      transactionId = "tx_high",
      risk = TransactionRisk.HIGH,
      result = TransactionAuthorizationResult.AUTHORIZED,
      reason = null,
    )
    val json = event.toNetworkJson()

    assertTrue(json.contains("tx_high"))
    listOf("rawDEK", "walletDEK", "plaintext", "walletPlaintext", SECRET.decodeToString()).forEach {
      assertFalse(json.contains(it, ignoreCase = true))
    }
  }

  @Test
  fun productionCryptoSessionDriverLogsOnlyOrderLengthAndZeroizedBooleans() = runTest {
    val fixture = WalletCryptoFixture.load()
    val crypto = AndroidWalletLocalCrypto(FakePasskeyPrfProvider(fixture.prfOutput), InMemorySecureWalletVersionStore())
    val persisted = crypto.createFixtureWallet(fixture)
    val plaintext = crypto.unlockFixtureWallet(fixture, persisted)
    val events = mutableListOf<String>()
    val session = WalletUnlockSession.create(fixture.walletId, plaintext, issuedAtMillis = 5_000, ttlMillis = 250)
    plaintext.fill(0)
    val service = TransactionReauthService(
      clock = FakeWalletSessionClock(5_000),
      summaryCallback = { events += "summary" },
      freshUvPrfHook = {
        events += "reauth"
        TransactionReauthResult.Verified
      },
    )

    service.authorize(fixture.transaction("tx_driver", TransactionRisk.HIGH), session)
    session.handleAppBackgrounded()

    assertEquals(listOf("summary", "reauth"), events)
    assertTrue(session.isZeroized)
    println(
      "TODO16_MANUAL_DRIVER Android order=${events.joinToString(">")} " +
        "plaintextBytes=${session.plaintextByteCount} zeroizedAfterBackground=${session.isZeroized}",
    )
  }

  private fun failingService(result: TransactionReauthResult): TransactionReauthService =
    TransactionReauthService(
      clock = FakeWalletSessionClock(3_000),
      summaryCallback = {},
      freshUvPrfHook = { result },
    )

  private fun transaction(transactionId: String, risk: TransactionRisk): TransactionReauthRequest =
    TransactionReauthRequest(
      walletId = "wallet_01",
      transactionId = transactionId,
      risk = risk,
      summary = TransactionSummary(displayText = "Send 10 USDC to merchant"),
    )

  private fun WalletCryptoFixture.transaction(transactionId: String, risk: TransactionRisk): TransactionReauthRequest =
    TransactionReauthRequest(
      walletId = walletId,
      transactionId = transactionId,
      risk = risk,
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
    val SECRET = "session-wallet-plaintext".encodeToByteArray()
  }
}
