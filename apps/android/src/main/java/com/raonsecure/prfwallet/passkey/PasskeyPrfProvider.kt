package com.raonsecure.prfwallet.passkey

import javax.crypto.Mac
import javax.crypto.SecretKey

private const val HMAC_SHA256 = "HmacSHA256"

data class PasskeyPrfRequest(
  val credentialId: String,
  val inputBase64Url: String,
)

class PrfKeyDerivationParameters(
  salt: ByteArray,
  info: ByteArray,
  val outputByteCount: Int = 32,
) {
  private val salt = salt.copyOf()
  private val info = info.copyOf()

  internal fun saltCopy(): ByteArray = salt.copyOf()

  internal fun infoCopy(): ByteArray = info.copyOf()
}

enum class PasskeyPrfProviderError {
  INVALID_DERIVATION_PARAMETERS,
  UNAVAILABLE,
}

class PasskeyPrfProviderException(
  val code: PasskeyPrfProviderError,
) : Exception(code.name)

class LocalDerivedKey internal constructor(
  private val key: SecretKey,
) {
  fun authenticate(localData: ByteArray): ByteArray =
    Mac.getInstance(HMAC_SHA256).run {
      init(key)
      doFinal(localData)
    }
}

interface PasskeyPrfProvider {
  suspend fun deriveLocalKey(
    request: PasskeyPrfRequest,
    parameters: PrfKeyDerivationParameters,
  ): LocalDerivedKey
}
