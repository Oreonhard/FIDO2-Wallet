package com.raonsecure.prfwallet.passkey

import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal const val AES_256_KEY_BYTES = 32
internal const val AES_GCM_NONCE_BYTES = 12
internal const val AES_GCM_256 = "AES-GCM-256"
internal const val HKDF_SHA256 = "HKDF-SHA256"
internal const val HKDF_INFO_LABEL = "wallet-kek:v1"

private const val AES_GCM = "AES/GCM/NoPadding"
private const val AES_GCM_TAG_BITS = 128
private const val PRF_RANDOM_BYTES = 32
private const val PRF_INPUT_LABEL = "wallet-prf-input:v1"
private const val HKDF_SALT_LABEL = "wallet-kek-hkdf-salt:v1"

internal data class LocalKek(
  val key: LocalDerivedKey,
  val info: String,
  val infoHash: ByteArray,
)

internal fun derivePrfInput(request: WalletCreateRequest): ByteArray =
  derivePrfInput(
    rpId = request.rpId,
    walletId = request.walletId,
    credentialId = request.credentialId,
    wrappingVersion = request.wrappingVersion,
    clientRandom = request.clientRandom,
    serverRandom = request.serverRandom,
  )

internal fun derivePrfInput(request: WalletUnlockRequest): ByteArray =
  derivePrfInput(
    rpId = request.rpId,
    walletId = request.walletId,
    credentialId = request.credentialId,
    wrappingVersion = request.wrappingVersion,
    clientRandom = request.clientRandom,
    serverRandom = request.serverRandom,
  )

internal fun hkdfSalt(
  rpId: String,
  userId: String,
  walletId: String,
): ByteArray = walletSha256("$HKDF_SALT_LABEL$rpId$userId$walletId".encodeToByteArray())

internal fun walletAesGcmEncrypt(
  key: ByteArray,
  nonce: ByteArray,
  aad: ByteArray,
  plaintext: ByteArray,
): ByteArray = walletAesGcm(Cipher.ENCRYPT_MODE, key, nonce, aad, plaintext)

internal fun walletAesGcmDecrypt(
  key: ByteArray,
  nonce: ByteArray,
  aad: ByteArray,
  ciphertext: ByteArray,
): ByteArray =
  try {
    walletAesGcm(Cipher.DECRYPT_MODE, key, nonce, aad, ciphertext)
  } catch (_: GeneralSecurityException) {
    throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED)
  }

internal fun validateRandoms(clientRandom: ByteArray, serverRandom: ByteArray) {
  requireWalletLength(clientRandom, PRF_RANDOM_BYTES, WalletLocalCryptoErrorCode.INVALID_RANDOM_LENGTH)
  requireWalletLength(serverRandom, PRF_RANDOM_BYTES, WalletLocalCryptoErrorCode.INVALID_RANDOM_LENGTH)
}

internal fun requireWalletLength(
  value: ByteArray,
  expected: Int,
  code: WalletLocalCryptoErrorCode,
) {
  if (value.size != expected) throw WalletLocalCryptoException(code)
}

internal fun walletBase64Encode(value: ByteArray): String =
  Base64.getUrlEncoder().withoutPadding().encodeToString(value)

internal fun walletBase64Decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)

internal fun walletSha256(value: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(value)

private fun derivePrfInput(
  rpId: String,
  walletId: String,
  credentialId: String,
  wrappingVersion: Int,
  clientRandom: ByteArray,
  serverRandom: ByteArray,
): ByteArray {
  validateRandoms(clientRandom, serverRandom)
  val context = "$PRF_INPUT_LABEL$rpId$walletId$credentialId$wrappingVersion".encodeToByteArray()
  return walletSha256(context + clientRandom + serverRandom)
}

private fun walletAesGcm(
  mode: Int,
  key: ByteArray,
  nonce: ByteArray,
  aad: ByteArray,
  input: ByteArray,
): ByteArray {
  requireWalletLength(key, AES_256_KEY_BYTES, WalletLocalCryptoErrorCode.INVALID_WALLET_DEK_LENGTH)
  requireWalletLength(nonce, AES_GCM_NONCE_BYTES, WalletLocalCryptoErrorCode.INVALID_NONCE_LENGTH)
  return Cipher.getInstance(AES_GCM).run {
    init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
    updateAAD(aad)
    doFinal(input)
  }
}
