package com.raonsecure.prfwallet.recovery

import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

private const val AES_256_KEY_BYTES = 32
private const val AES_GCM_NONCE_BYTES = 12
private const val AES_GCM_TAG_BYTES = 16
private const val AES_GCM_TAG_BITS = 128
private const val AES_GCM = "AES/GCM/NoPadding"

enum class RecoveryCryptoErrorCode {
  INVALID_RECOVERY_KEY_LENGTH,
  INVALID_WALLET_DEK_LENGTH,
  INVALID_NONCE_LENGTH,
  INVALID_CIPHERTEXT_LENGTH,
  AUTHENTICATION_FAILED,
}

class RecoveryCryptoException(
  val code: RecoveryCryptoErrorCode,
) : IllegalStateException(code.name)

interface RecoveryRandomSource {
  fun nextBytes(size: Int): ByteArray
}

class SecureRecoveryRandomSource(
  private val secureRandom: SecureRandom = SecureRandom(),
) : RecoveryRandomSource {
  override fun nextBytes(size: Int): ByteArray = ByteArray(size).also(secureRandom::nextBytes)
}

data class RecoveryKey(
  val rawBytes: ByteArray,
) {
  val displayCode: String
    get() = "REC1-${base64Url(rawBytes)}-${base64Url(sha256(rawBytes).copyOfRange(0, 4))}"
}

data class RecoveryWrappingContext(
  val rpId: String,
  val userId: String,
  val walletId: String,
  val walletVersion: Int,
  val dekId: String,
  val recoveryKeyId: String,
  val wrappingVersion: Int,
)

data class RecoveryWrapping(
  val recoveryKeyId: String,
  val recoveryMethodType: String,
  val walletVersion: Int,
  val dekId: String,
  val kdfAlg: String,
  val kdfSalt: String,
  val kdfInfo: String,
  val wrappingAlg: String,
  val wrappingVersion: Int,
  val wrappedDek: String,
  val wrappedDekNonce: String,
  val wrappedDekAad: String,
) {
  fun toServerPayload(): String =
    JSONObject()
      .put("recoveryKeyId", recoveryKeyId)
      .put("recoveryMethodType", recoveryMethodType)
      .put("walletVersion", walletVersion)
      .put("dekId", dekId)
      .put("kdfAlg", kdfAlg)
      .put("kdfSalt", kdfSalt)
      .put("kdfInfo", kdfInfo)
      .put("wrappingAlg", wrappingAlg)
      .put("wrappingVersion", wrappingVersion)
      .put("wrappedDEK", wrappedDek)
      .put("wrappedDEKNonce", wrappedDekNonce)
      .put("wrappedDEKAad", wrappedDekAad)
      .toString()
}

class RecoveryKeyService(
  private val randomSource: RecoveryRandomSource = SecureRecoveryRandomSource(),
) {
  fun generateRecoveryKey(): RecoveryKey {
    val raw = randomSource.nextBytes(AES_256_KEY_BYTES)
    requireLength(raw, AES_256_KEY_BYTES, RecoveryCryptoErrorCode.INVALID_RECOVERY_KEY_LENGTH)
    return RecoveryKey(raw)
  }

  fun wrapWalletDek(
    walletDek: ByteArray,
    key: RecoveryKey,
    context: RecoveryWrappingContext,
  ): RecoveryWrapping {
    requireLength(key.rawBytes, AES_256_KEY_BYTES, RecoveryCryptoErrorCode.INVALID_RECOVERY_KEY_LENGTH)
    requireLength(walletDek, AES_256_KEY_BYTES, RecoveryCryptoErrorCode.INVALID_WALLET_DEK_LENGTH)
    val nonce = randomSource.nextBytes(AES_GCM_NONCE_BYTES)
    requireLength(nonce, AES_GCM_NONCE_BYTES, RecoveryCryptoErrorCode.INVALID_NONCE_LENGTH)
    val material = recoveryKek(key, context)
    val aad = recoveryWrappingAad(context, material.salt, material.infoHash)
    val wrapped = aesGcm(Cipher.ENCRYPT_MODE, material.key, nonce, aad.canonical.encodeToByteArray(), walletDek)
    return RecoveryWrapping(
      recoveryKeyId = context.recoveryKeyId,
      recoveryMethodType = "random_code",
      walletVersion = context.walletVersion,
      dekId = context.dekId,
      kdfAlg = "HKDF-SHA256",
      kdfSalt = base64Url(material.salt),
      kdfInfo = material.info,
      wrappingAlg = "AES-GCM-256",
      wrappingVersion = context.wrappingVersion,
      wrappedDek = base64Url(wrapped),
      wrappedDekNonce = base64Url(nonce),
      wrappedDekAad = base64Url(aad.hash),
    )
  }

  fun unwrapWalletDek(
    wrapping: RecoveryWrapping,
    key: RecoveryKey,
    context: RecoveryWrappingContext,
  ): ByteArray {
    requireLength(key.rawBytes, AES_256_KEY_BYTES, RecoveryCryptoErrorCode.INVALID_RECOVERY_KEY_LENGTH)
    val material = recoveryKek(key, context)
    val aad = recoveryWrappingAad(context, material.salt, material.infoHash)
    if (wrapping.wrappedDekAad != base64Url(aad.hash)) {
      throw RecoveryCryptoException(RecoveryCryptoErrorCode.AUTHENTICATION_FAILED)
    }
    val ciphertext = base64UrlDecode(wrapping.wrappedDek)
    if (ciphertext.size < AES_GCM_TAG_BYTES) {
      throw RecoveryCryptoException(RecoveryCryptoErrorCode.INVALID_CIPHERTEXT_LENGTH)
    }
    return try {
      aesGcm(
        Cipher.DECRYPT_MODE,
        material.key,
        base64UrlDecode(wrapping.wrappedDekNonce),
        aad.canonical.encodeToByteArray(),
        ciphertext,
      )
    } catch (_: GeneralSecurityException) {
      throw RecoveryCryptoException(RecoveryCryptoErrorCode.AUTHENTICATION_FAILED)
    }
  }
}

data class RecoveryKekMaterial(
  val key: ByteArray,
  val salt: ByteArray,
  val info: String,
  val infoHash: ByteArray,
)

data class RecoveryAad(
  val canonical: String,
  val hash: ByteArray,
)

private fun recoveryKek(
  key: RecoveryKey,
  context: RecoveryWrappingContext,
): RecoveryKekMaterial {
  val salt = sha256("wallet-recovery-kek-salt:v1${context.rpId}${context.userId}${context.walletId}".encodeToByteArray())
  val info = "wallet-recovery:v1:${context.rpId}:${context.userId}:${context.walletId}:${context.wrappingVersion}"
  return RecoveryKekMaterial(
    key = hkdfSha256(key.rawBytes, salt, info.encodeToByteArray(), AES_256_KEY_BYTES),
    salt = salt,
    info = info,
    infoHash = sha256(info.encodeToByteArray()),
  )
}

private fun recoveryWrappingAad(
  context: RecoveryWrappingContext,
  kdfSaltHash: ByteArray,
  kdfInfoHash: ByteArray,
): RecoveryAad {
  val canonical =
    "{\"dek_id\":\"${escape(context.dekId)}\",\"kdf_alg\":\"HKDF-SHA256\"," +
      "\"kdf_info_hash\":\"${base64Url(kdfInfoHash)}\",\"kdf_salt_hash\":\"${base64Url(kdfSaltHash)}\"," +
      "\"purpose\":\"wallet-recovery-dek-wrap\"," +
      "\"recovery_key_id\":\"${escape(context.recoveryKeyId)}\",\"recovery_method_type\":\"random_code\"," +
      "\"rp_id\":\"${escape(context.rpId)}\",\"user_id\":\"${escape(context.userId)}\"," +
      "\"wallet_id\":\"${escape(context.walletId)}\",\"wallet_version\":${context.walletVersion}," +
      "\"wrapping_alg\":\"AES-GCM-256\",\"wrapping_version\":${context.wrappingVersion}}"
  return RecoveryAad(canonical, sha256(canonical.encodeToByteArray()))
}

private fun hkdfSha256(
  ikm: ByteArray,
  salt: ByteArray,
  info: ByteArray,
  length: Int,
): ByteArray {
  val prk = hmacSha256(salt, ikm)
  val output = mutableListOf<Byte>()
  var previous = ByteArray(0)
  var counter = 1
  while (output.size < length) {
    previous = hmacSha256(prk, previous + info + byteArrayOf(counter.toByte()))
    output.addAll(previous.toList())
    counter += 1
  }
  return output.take(length).toByteArray()
}

private fun aesGcm(
  mode: Int,
  key: ByteArray,
  nonce: ByteArray,
  aad: ByteArray,
  input: ByteArray,
): ByteArray {
  requireLength(nonce, AES_GCM_NONCE_BYTES, RecoveryCryptoErrorCode.INVALID_NONCE_LENGTH)
  return Cipher.getInstance(AES_GCM).run {
    init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
    updateAAD(aad)
    doFinal(input)
  }
}

private fun hmacSha256(key: ByteArray, input: ByteArray): ByteArray =
  Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(key, "HmacSHA256"))
    doFinal(input)
  }

private fun requireLength(
  value: ByteArray,
  expected: Int,
  code: RecoveryCryptoErrorCode,
) {
  if (value.size != expected) throw RecoveryCryptoException(code)
}

private fun sha256(value: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(value)

private fun base64Url(value: ByteArray): String =
  Base64.getUrlEncoder().withoutPadding().encodeToString(value)

private fun base64UrlDecode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)

private fun escape(value: String): String = value.replace("\\", "\\\\").replace("\"", "\\\"")
