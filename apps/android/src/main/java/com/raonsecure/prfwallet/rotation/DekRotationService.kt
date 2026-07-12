package com.raonsecure.prfwallet.rotation

import com.raonsecure.prfwallet.passkey.AES_256_KEY_BYTES
import com.raonsecure.prfwallet.passkey.AES_GCM_256
import com.raonsecure.prfwallet.passkey.AES_GCM_NONCE_BYTES
import com.raonsecure.prfwallet.passkey.HKDF_INFO_LABEL
import com.raonsecure.prfwallet.passkey.HKDF_SHA256
import com.raonsecure.prfwallet.passkey.PasskeyPrfProvider
import com.raonsecure.prfwallet.passkey.PasskeyPrfProviderError
import com.raonsecure.prfwallet.passkey.PasskeyPrfProviderException
import com.raonsecure.prfwallet.passkey.PasskeyPrfRequest
import com.raonsecure.prfwallet.passkey.PrfKeyDerivationParameters
import com.raonsecure.prfwallet.passkey.WalletCreateRequest
import com.raonsecure.prfwallet.passkey.WalletLocalCryptoException
import com.raonsecure.prfwallet.passkey.dekWrappingAad
import com.raonsecure.prfwallet.passkey.derivePrfInput
import com.raonsecure.prfwallet.passkey.hkdfSalt
import com.raonsecure.prfwallet.passkey.walletAesGcmEncrypt
import com.raonsecure.prfwallet.passkey.walletBase64Encode
import com.raonsecure.prfwallet.passkey.walletBlobAad
import com.raonsecure.prfwallet.passkey.walletSha256
import com.raonsecure.prfwallet.recovery.RecoveryCryptoException
import com.raonsecure.prfwallet.recovery.RecoveryKey
import com.raonsecure.prfwallet.recovery.RecoveryKeyService
import com.raonsecure.prfwallet.recovery.RecoveryRandomSource
import com.raonsecure.prfwallet.recovery.RecoveryWrapping
import com.raonsecure.prfwallet.recovery.RecoveryWrappingContext
import java.security.GeneralSecurityException
import java.security.SecureRandom
import org.json.JSONArray
import org.json.JSONObject

enum class DekRotationErrorCode { INVALID_ENTROPY_LENGTH, NO_ACTIVE_CREDENTIAL_WRAPPINGS, PRF_UNSUPPORTED, PRF_UNAVAILABLE, CRYPTO_FAILURE }

class DekRotationException(val code: DekRotationErrorCode, val partialPayload: RotatedWalletPayload? = null) : IllegalStateException(code.name)

interface DekRotationEntropySource { fun nextBytes(size: Int): ByteArray }

class SecureDekRotationEntropySource(
  private val secureRandom: SecureRandom = SecureRandom(),
) : DekRotationEntropySource {
  override fun nextBytes(size: Int): ByteArray = ByteArray(size).also(secureRandom::nextBytes)
}

data class DekRotationRequest(
  val rpId: String,
  val userId: String,
  val walletId: String,
  val expectedWalletVersion: Int,
  val walletVersion: Int,
  val blobVersion: Int,
  val dekId: String,
  val walletPlaintext: ByteArray,
  val activeCredentials: List<DekRotationCredential>,
  val revokedCredentialIds: Set<String> = emptySet(),
  val activeRecoveryKeys: List<DekRotationRecoveryKey> = emptyList(),
)

data class DekRotationCredential(
  val credentialId: String,
  val wrappingVersion: Int,
  val clientRandom: ByteArray,
  val serverRandom: ByteArray,
)

data class DekRotationRecoveryKey(val recoveryKeyId: String, val wrappingVersion: Int, val recoveryKey: RecoveryKey)

data class RotatedWalletPayload(
  val walletId: String,
  val expectedWalletVersion: Int,
  val walletVersion: Int,
  val blobVersion: Int,
  val dekId: String,
  val aeadAlg: String,
  val encryptedWalletBlob: String,
  val encryptedBlobNonce: String,
  val encryptedBlobAad: String,
  val activeKeyWrappings: List<RotatedCredentialWrapping>,
  val activeRecoveryWrappings: List<RecoveryWrapping>,
) {
  fun toRotationCompleteRequestJson(): String =
    JSONObject()
      .put("expectedWalletVersion", expectedWalletVersion)
      .put("walletVersion", walletVersion)
      .put("blobVersion", blobVersion)
      .put("dekId", dekId)
      .put("aeadAlg", aeadAlg)
      .put("encryptedWalletBlob", encryptedWalletBlob)
      .put("encryptedBlobNonce", encryptedBlobNonce)
      .put("encryptedBlobAad", encryptedBlobAad)
      .put("activeKeyWrappings", JSONArray(activeKeyWrappings.map { it.toJson() }))
      .put("activeRecoveryWrappings", JSONArray(activeRecoveryWrappings.map { JSONObject(it.toServerPayload()) }))
      .toString()
}

data class RotatedCredentialWrapping(
  val credentialId: String,
  val prfInput: String,
  val kdfAlg: String,
  val kdfInfo: String,
  val wrappingAlg: String,
  val wrappingVersion: Int,
  val wrappedDek: String,
  val wrappedDekNonce: String,
  val wrappedDekAad: String,
) {
  fun toJson(): JSONObject =
    JSONObject()
      .put("credentialId", credentialId)
      .put("prfInput", prfInput)
      .put("kdfAlg", kdfAlg)
      .put("kdfInfo", kdfInfo)
      .put("wrappingAlg", wrappingAlg)
      .put("wrappingVersion", wrappingVersion)
      .put("wrappedDEK", wrappedDek)
      .put("wrappedDEKNonce", wrappedDekNonce)
      .put("wrappedDEKAad", wrappedDekAad)
}

class DekRotationService(
  private val prfProvider: PasskeyPrfProvider,
  private val entropySource: DekRotationEntropySource = SecureDekRotationEntropySource(),
) {
  private val recoveryKeys = RecoveryKeyService(RotationRecoveryRandomSource(entropySource))

  suspend fun rotate(request: DekRotationRequest): RotatedWalletPayload {
    val activeCredentials = request.activeCredentials.filter { it.credentialId !in request.revokedCredentialIds }
    if (activeCredentials.isEmpty()) throw DekRotationException(DekRotationErrorCode.NO_ACTIVE_CREDENTIAL_WRAPPINGS)
    val walletDek = entropySource.nextBytes(AES_256_KEY_BYTES)
    val blobNonce = entropySource.nextBytes(AES_GCM_NONCE_BYTES)
    try {
      requireEntropy(walletDek, AES_256_KEY_BYTES)
      requireEntropy(blobNonce, AES_GCM_NONCE_BYTES)
      val blobAad = walletBlobAad(request.walletCreateRequest(activeCredentials.first()))
      val encryptedBlob =
        walletAesGcmEncrypt(walletDek, blobNonce, blobAad.canonical.encodeToByteArray(), request.walletPlaintext)
      val credentialWrappings = activeCredentials.map { wrapCredentialDek(request, it, walletDek) }
      val recoveryWrappings = request.activeRecoveryKeys.map { wrapRecoveryDek(request, it, walletDek) }
      return RotatedWalletPayload(
        walletId = request.walletId,
        expectedWalletVersion = request.expectedWalletVersion,
        walletVersion = request.walletVersion,
        blobVersion = request.blobVersion,
        dekId = request.dekId,
        aeadAlg = AES_GCM_256,
        encryptedWalletBlob = walletBase64Encode(encryptedBlob),
        encryptedBlobNonce = walletBase64Encode(blobNonce),
        encryptedBlobAad = walletBase64Encode(blobAad.hash),
        activeKeyWrappings = credentialWrappings,
        activeRecoveryWrappings = recoveryWrappings,
      )
    } catch (error: DekRotationException) {
      throw error
    } catch (_: WalletLocalCryptoException) {
      throw DekRotationException(DekRotationErrorCode.CRYPTO_FAILURE)
    } catch (_: RecoveryCryptoException) {
      throw DekRotationException(DekRotationErrorCode.CRYPTO_FAILURE)
    } catch (_: GeneralSecurityException) {
      throw DekRotationException(DekRotationErrorCode.CRYPTO_FAILURE)
    } finally {
      walletDek.fill(0)
      blobNonce.fill(0)
    }
  }

  private suspend fun wrapCredentialDek(
    request: DekRotationRequest,
    credential: DekRotationCredential,
    walletDek: ByteArray,
  ): RotatedCredentialWrapping {
    val createRequest = request.walletCreateRequest(credential)
    val prfInput = derivePrfInput(createRequest)
    val kdfInfo =
      "$HKDF_INFO_LABEL${request.rpId}${request.userId}${request.walletId}${credential.credentialId}${credential.wrappingVersion}"
    val localKey =
      try {
        prfProvider.deriveLocalKey(
          PasskeyPrfRequest(
            credentialId = credential.credentialId,
            inputBase64Url = walletBase64Encode(prfInput),
            rpId = request.rpId,
          ),
          PrfKeyDerivationParameters(
            hkdfSalt(request.rpId, request.userId, request.walletId),
            kdfInfo.encodeToByteArray(),
          ),
        )
      } catch (error: PasskeyPrfProviderException) {
        throw DekRotationException(error.toRotationCode())
      }
    val wrapNonce = entropySource.nextBytes(AES_GCM_NONCE_BYTES)
    requireEntropy(wrapNonce, AES_GCM_NONCE_BYTES)
    val wrapAad = dekWrappingAad(createRequest, prfInput, walletSha256(kdfInfo.encodeToByteArray()))
    val wrappedDek = localKey.encryptAesGcm(wrapNonce, wrapAad.canonical.encodeToByteArray(), walletDek)
    return RotatedCredentialWrapping(
      credentialId = credential.credentialId,
      prfInput = walletBase64Encode(prfInput),
      kdfAlg = HKDF_SHA256,
      kdfInfo = kdfInfo,
      wrappingAlg = AES_GCM_256,
      wrappingVersion = credential.wrappingVersion,
      wrappedDek = walletBase64Encode(wrappedDek),
      wrappedDekNonce = walletBase64Encode(wrapNonce),
      wrappedDekAad = walletBase64Encode(wrapAad.hash),
    )
  }

  private fun wrapRecoveryDek(
    request: DekRotationRequest,
    recovery: DekRotationRecoveryKey,
    walletDek: ByteArray,
  ): RecoveryWrapping =
    recoveryKeys.wrapWalletDek(
      walletDek,
      recovery.recoveryKey,
      RecoveryWrappingContext(
        rpId = request.rpId,
        userId = request.userId,
        walletId = request.walletId,
        walletVersion = request.walletVersion,
        dekId = request.dekId,
        recoveryKeyId = recovery.recoveryKeyId,
        wrappingVersion = recovery.wrappingVersion,
      ),
    )

  private fun DekRotationRequest.walletCreateRequest(credential: DekRotationCredential): WalletCreateRequest =
    WalletCreateRequest(
      rpId = rpId,
      userId = userId,
      walletId = walletId,
      credentialId = credential.credentialId,
      wrappingVersion = credential.wrappingVersion,
      walletVersion = walletVersion,
      blobVersion = blobVersion,
      dekId = dekId,
      clientRandom = credential.clientRandom,
      serverRandom = credential.serverRandom,
      walletPlaintext = walletPlaintext,
    )

  private fun PasskeyPrfProviderException.toRotationCode(): DekRotationErrorCode =
    if (code == PasskeyPrfProviderError.PRF_NOT_RETURNED) {
      DekRotationErrorCode.PRF_UNSUPPORTED
    } else {
      DekRotationErrorCode.PRF_UNAVAILABLE
    }
}

private class RotationRecoveryRandomSource(
  private val entropySource: DekRotationEntropySource,
) : RecoveryRandomSource {
  override fun nextBytes(size: Int): ByteArray = entropySource.nextBytes(size)
}

private fun requireEntropy(value: ByteArray, expected: Int) {
  if (value.size != expected) throw DekRotationException(DekRotationErrorCode.INVALID_ENTROPY_LENGTH)
}
