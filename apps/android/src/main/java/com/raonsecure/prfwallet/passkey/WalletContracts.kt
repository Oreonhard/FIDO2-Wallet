package com.raonsecure.prfwallet.passkey

import java.security.SecureRandom
import org.json.JSONObject

enum class WalletLocalCryptoErrorCode {
  INVALID_RANDOM_LENGTH,
  INVALID_NONCE_LENGTH,
  INVALID_WALLET_DEK_LENGTH,
  PRF_UNSUPPORTED,
  PRF_UNAVAILABLE,
  CREDENTIAL_WRAPPING_NOT_FOUND,
  CREDENTIAL_PRF_INPUT_MISMATCH,
  WRAPPING_VERSION_MISMATCH,
  ROLLBACK_DETECTED,
  AUTHENTICATION_FAILED,
}

class WalletLocalCryptoException(
  val code: WalletLocalCryptoErrorCode,
) : IllegalStateException(code.name)

data class WalletCreateRequest(
  val rpId: String,
  val userId: String,
  val walletId: String,
  val credentialId: String,
  val wrappingVersion: Int,
  val walletVersion: Int,
  val blobVersion: Int,
  val dekId: String,
  val clientRandom: ByteArray,
  val serverRandom: ByteArray,
  val walletPlaintext: ByteArray,
  val challengeBase64Url: String = "",
  val userVerification: String = "required",
  val credentialTransports: List<String> = emptyList(),
  val timeoutMilliseconds: Long? = null,
)

data class WalletUnlockRequest(
  val rpId: String,
  val userId: String,
  val walletId: String,
  val credentialId: String,
  val wrappingVersion: Int,
  val clientRandom: ByteArray,
  val serverRandom: ByteArray,
  val persistedWallet: PersistedWalletBlob,
  val challengeBase64Url: String = "",
  val userVerification: String = "required",
  val credentialTransports: List<String> = emptyList(),
  val timeoutMilliseconds: Long? = null,
)

data class PrfSelfTestAssertionContext(
  val rpId: String,
  val challengeBase64Url: String,
  val userVerification: String,
  val credentialId: String,
  val prfInputBase64Url: String,
  val credentialTransports: List<String> = emptyList(),
  val timeoutMilliseconds: Long? = null,
)

data class PrfSelfTestRequest(
  val assertionContext: PrfSelfTestAssertionContext,
  val assertionCredentialJson: String,
)

data class PrfSelfTestResult(
  val credentialId: String,
  val serverVerifyPayload: String,
  val localKeySelfTestHashBase64Url: String,
)

data class PersistedWalletBlob(
  val walletId: String,
  val walletVersion: Int,
  val blobVersion: Int,
  val dekId: String,
  val aeadAlg: String,
  val encryptedWalletBlobBase64Url: String,
  val encryptedBlobNonceBase64Url: String,
  val encryptedBlobAadBase64Url: String,
  val keyWrapping: PersistedCredentialDekWrapping,
) {
  fun toServerCompletePayload(): String =
    JSONObject()
      .put("walletVersion", walletVersion)
      .put("blobVersion", blobVersion)
      .put("dekId", dekId)
      .put("aeadAlg", aeadAlg)
      .put("encryptedWalletBlob", encryptedWalletBlobBase64Url)
      .put("encryptedBlobNonce", encryptedBlobNonceBase64Url)
      .put("encryptedBlobAad", encryptedBlobAadBase64Url)
      .put("keyWrapping", keyWrapping.toJson())
      .toString()
}

data class PersistedCredentialDekWrapping(
  val credentialId: String,
  val prfInputBase64Url: String,
  val kdfAlg: String,
  val kdfInfo: String,
  val wrappingAlg: String,
  val wrappingVersion: Int,
  val wrappedDekBase64Url: String,
  val wrappedDekNonceBase64Url: String,
  val wrappedDekAadBase64Url: String,
) {
  fun toJson(): JSONObject =
    JSONObject()
      .put("credentialId", credentialId)
      .put("prfInput", prfInputBase64Url)
      .put("kdfAlg", kdfAlg)
      .put("kdfInfo", kdfInfo)
      .put("wrappingAlg", wrappingAlg)
      .put("wrappingVersion", wrappingVersion)
      .put("wrappedDEK", wrappedDekBase64Url)
      .put("wrappedDEKNonce", wrappedDekNonceBase64Url)
      .put("wrappedDEKAad", wrappedDekAadBase64Url)
}

interface WalletRandomSource {
  fun nextBytes(size: Int): ByteArray
}

class SecureRandomWalletRandomSource(
  private val secureRandom: SecureRandom = SecureRandom(),
) : WalletRandomSource {
  override fun nextBytes(size: Int): ByteArray = ByteArray(size).also(secureRandom::nextBytes)
}

interface SecureWalletVersionStore {
  fun lastSeenWalletVersion(walletId: String): Int?

  fun recordSeenWalletVersion(walletId: String, walletVersion: Int)
}

class InMemorySecureWalletVersionStore : SecureWalletVersionStore {
  private val versions = mutableMapOf<String, Int>()

  override fun lastSeenWalletVersion(walletId: String): Int? = versions[walletId]

  override fun recordSeenWalletVersion(walletId: String, walletVersion: Int) {
    val current = versions[walletId]
    if (current != null && walletVersion < current) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.ROLLBACK_DETECTED)
    }
    versions[walletId] = walletVersion
  }
}
