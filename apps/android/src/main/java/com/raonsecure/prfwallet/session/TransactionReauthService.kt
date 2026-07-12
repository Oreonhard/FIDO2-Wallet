package com.raonsecure.prfwallet.session

import kotlinx.coroutines.CancellationException
import org.json.JSONObject

private const val PRF_UNLOCK_GATE_TEXT = "PRF unlock gate for wallet plaintext only"

enum class TransactionRisk {
  NORMAL,
  HIGH,
}

enum class TransactionAuthorizationResult {
  AUTHORIZED,
  DENIED,
}

enum class TransactionReauthErrorCode {
  SESSION_EXPIRED,
  SESSION_BACKGROUNDED,
  SESSION_CLEARED,
  CANCELLED,
  AUTHENTICATION_FAILED,
  INVALID_SUMMARY,
}

class TransactionReauthException(
  val code: TransactionReauthErrorCode,
) : IllegalStateException(code.name)

data class TransactionSummary(
  val displayText: String,
)

data class TransactionReauthRequest(
  val walletId: String,
  val transactionId: String,
  val risk: TransactionRisk,
  val summary: TransactionSummary,
)

data class SameCeremonyPrfRequest(
  val walletId: String,
  val transactionId: String,
  val summary: TransactionSummary,
  val prfPurposeText: String,
)

enum class TransactionReauthResult {
  Verified,
  Cancelled,
  AuthenticationFailed,
}

data class TransactionAuthorization(
  val walletId: String,
  val transactionId: String,
  val result: TransactionAuthorizationResult,
)

data class TransactionReauthEvent(
  val walletId: String,
  val transactionId: String,
  val risk: TransactionRisk,
  val result: TransactionAuthorizationResult,
  val reason: TransactionReauthErrorCode?,
) {
  fun toNetworkJson(): String =
    JSONObject()
      .put("walletId", walletId)
      .put("transactionId", transactionId)
      .put("risk", risk.name)
      .put("result", result.name)
      .put("reason", reason?.name)
      .toString()
}

class TransactionReauthService(
  private val clock: WalletSessionClock = SystemWalletSessionClock,
  private val summaryCallback: (TransactionSummary) -> Unit,
  private val freshUvPrfHook: suspend (SameCeremonyPrfRequest) -> TransactionReauthResult,
) {
  suspend fun authorize(
    request: TransactionReauthRequest,
    session: WalletUnlockSession,
  ): TransactionAuthorization {
    ensureSummaryIsPresent(request)
    ensureSessionMatches(request, session)
    session.requireTransactionUsable(clock)
    summaryCallback(request.summary)
    session.requireTransactionUsable(clock)
    if (request.risk == TransactionRisk.HIGH) {
      authorizeHighRisk(request, session)
    }
    session.requireTransactionUsable(clock)
    return TransactionAuthorization(
      walletId = request.walletId,
      transactionId = request.transactionId,
      result = TransactionAuthorizationResult.AUTHORIZED,
    )
  }

  private suspend fun authorizeHighRisk(
    request: TransactionReauthRequest,
    session: WalletUnlockSession,
  ) {
    val result = try {
      freshUvPrfHook(request.sameCeremonyPrfRequest())
    } catch (error: CancellationException) {
      session.clearSensitiveData()
      throw TransactionReauthException(TransactionReauthErrorCode.CANCELLED)
    } catch (error: Throwable) {
      session.clearSensitiveData()
      throw error
    }
    when (result) {
      TransactionReauthResult.Verified -> Unit
      TransactionReauthResult.Cancelled -> {
        session.clearSensitiveData()
        throw TransactionReauthException(TransactionReauthErrorCode.CANCELLED)
      }
      TransactionReauthResult.AuthenticationFailed -> {
        session.clearSensitiveData()
        throw TransactionReauthException(TransactionReauthErrorCode.AUTHENTICATION_FAILED)
      }
    }
  }

  private fun TransactionReauthRequest.sameCeremonyPrfRequest(): SameCeremonyPrfRequest =
    SameCeremonyPrfRequest(
      walletId = walletId,
      transactionId = transactionId,
      summary = summary,
      prfPurposeText = PRF_UNLOCK_GATE_TEXT,
    )

  private fun ensureSessionMatches(
    request: TransactionReauthRequest,
    session: WalletUnlockSession,
  ) {
    if (request.walletId != session.walletId) {
      throw TransactionReauthException(TransactionReauthErrorCode.SESSION_CLEARED)
    }
  }

  private fun ensureSummaryIsPresent(request: TransactionReauthRequest) {
    if (request.summary.displayText.isBlank()) {
      throw TransactionReauthException(TransactionReauthErrorCode.INVALID_SUMMARY)
    }
  }
}

private fun WalletUnlockSession.requireTransactionUsable(clock: WalletSessionClock) {
  try {
    requireUsable(clock)
  } catch (error: WalletUnlockSessionException) {
    throw TransactionReauthException(error.code.toTransactionCode())
  }
}

private fun WalletUnlockSessionErrorCode.toTransactionCode(): TransactionReauthErrorCode =
  when (this) {
    WalletUnlockSessionErrorCode.SESSION_EXPIRED -> TransactionReauthErrorCode.SESSION_EXPIRED
    WalletUnlockSessionErrorCode.SESSION_BACKGROUNDED -> TransactionReauthErrorCode.SESSION_BACKGROUNDED
    WalletUnlockSessionErrorCode.SESSION_CLEARED -> TransactionReauthErrorCode.SESSION_CLEARED
  }
