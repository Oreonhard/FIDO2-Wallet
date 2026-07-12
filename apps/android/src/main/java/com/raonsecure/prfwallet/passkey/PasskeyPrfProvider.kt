package com.raonsecure.prfwallet.passkey

import javax.crypto.Mac
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val HMAC_SHA256 = "HmacSHA256"
private const val AES_GCM = "AES/GCM/NoPadding"
private const val AES_GCM_TAG_BITS = 128

data class PasskeyPrfRequest(
  val credentialId: String,
  val inputBase64Url: String,
  val requestJson: String? = null,
  val rpId: String? = null,
  val challengeBase64Url: String? = null,
  val userVerification: String? = null,
  val credentialTransports: List<String> = emptyList(),
  val timeoutMilliseconds: Long? = null,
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
  PRF_NOT_RETURNED,
}

enum class PasskeyPrfCapability {
  SUPPORTED,
  UNSUPPORTED,
  REQUIRES_ASSERTION_RESULT,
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

  internal fun encryptAesGcm(
    nonce: ByteArray,
    aad: ByteArray,
    plaintext: ByteArray,
  ): ByteArray =
    Cipher.getInstance(AES_GCM).run {
      init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
      updateAAD(aad)
      doFinal(plaintext)
    }

  internal fun decryptAesGcm(
    nonce: ByteArray,
    aad: ByteArray,
    ciphertext: ByteArray,
  ): ByteArray =
    Cipher.getInstance(AES_GCM).run {
      init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
      updateAAD(aad)
      doFinal(ciphertext)
    }
}

interface PasskeyPrfProvider {
  suspend fun prfCapability(rpId: String): PasskeyPrfCapability

  suspend fun deriveLocalKey(
    request: PasskeyPrfRequest,
    parameters: PrfKeyDerivationParameters,
  ): LocalDerivedKey
}
