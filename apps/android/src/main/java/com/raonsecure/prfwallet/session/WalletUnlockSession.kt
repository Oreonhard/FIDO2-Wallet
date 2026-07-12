package com.raonsecure.prfwallet.session

interface WalletSessionClock {
  fun nowMillis(): Long
}

object SystemWalletSessionClock : WalletSessionClock {
  override fun nowMillis(): Long = System.currentTimeMillis()
}

enum class WalletUnlockSessionErrorCode {
  SESSION_EXPIRED,
  SESSION_BACKGROUNDED,
  SESSION_CLEARED,
}

class WalletUnlockSessionException(
  val code: WalletUnlockSessionErrorCode,
) : IllegalStateException(code.name)

class WalletUnlockSession private constructor(
  val walletId: String,
  private val plaintext: SensitiveBuffer,
  private val expiresAtMillis: Long,
) {
  private val lock = Any()
  private var backgrounded = false

  val isCleared: Boolean
    get() = synchronized(lock) { plaintext.isCleared }

  val isZeroized: Boolean
    get() = synchronized(lock) { plaintext.isZeroized }

  val plaintextByteCount: Int
    get() = synchronized(lock) { plaintext.size }

  fun handleAppBackgrounded() {
    synchronized(lock) {
      backgrounded = true
      plaintext.clear()
    }
  }

  fun clearSensitiveData() {
    synchronized(lock) {
      plaintext.clear()
    }
  }

  fun requireUsable(clock: WalletSessionClock) {
    synchronized(lock) {
      val denial = denialCodeLocked(clock.nowMillis())
      if (denial != null) {
        plaintext.clear()
        throw WalletUnlockSessionException(denial)
      }
    }
  }

  private fun denialCodeLocked(nowMillis: Long): WalletUnlockSessionErrorCode? =
    when {
      backgrounded -> WalletUnlockSessionErrorCode.SESSION_BACKGROUNDED
      nowMillis >= expiresAtMillis -> WalletUnlockSessionErrorCode.SESSION_EXPIRED
      plaintext.isCleared -> WalletUnlockSessionErrorCode.SESSION_CLEARED
      else -> null
    }

  companion object {
    fun create(
      walletId: String,
      walletPlaintext: ByteArray,
      issuedAtMillis: Long,
      ttlMillis: Long,
    ): WalletUnlockSession {
      require(ttlMillis > 0) { "ttlMillis must be positive" }
      return WalletUnlockSession(
        walletId = walletId,
        plaintext = SensitiveBuffer.copyOf(walletPlaintext),
        expiresAtMillis = issuedAtMillis + ttlMillis,
      )
    }
  }
}
