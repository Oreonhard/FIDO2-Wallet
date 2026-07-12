package com.raonsecure.prfwallet.passkey

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.interfaces.XECPublicKey
import java.security.spec.NamedParameterSpec
import java.security.spec.XECPublicKeySpec
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class PairingKeyPair(
  val privateKey: PrivateKey,
  val publicKeyBase64Url: String,
)

data class PairingEncryptedDek(
  val encryptedDekPayload: String,
  val encryptedDekPayloadNonce: String,
  val encryptedDekPayloadAad: String,
)

object PairingCoordinator {
  private val x25519 = NamedParameterSpec("X25519")

  fun generateKeyPair(): PairingKeyPair {
    val generator = KeyPairGenerator.getInstance("X25519")
    generator.initialize(x25519)
    val pair = generator.generateKeyPair()
    return PairingKeyPair(pair.private, walletBase64Encode(rawPublicKey(pair.public)))
  }

  fun deriveSas(
    privateKey: PrivateKey,
    peerPublicKeyBase64Url: String,
    transcript: PairingTranscript,
  ): String {
    val bytes = hkdf(
      secret = sharedSecret(privateKey, peerPublicKeyBase64Url),
      salt = walletBase64Decode(transcript.hashBase64Url()),
      info = "wallet-pairing:sas:v1".encodeToByteArray(),
      length = 4,
    )
    val value = ((bytes[0].toUInt() and 0xffu) shl 24) or
      ((bytes[1].toUInt() and 0xffu) shl 16) or
      ((bytes[2].toUInt() and 0xffu) shl 8) or
      (bytes[3].toUInt() and 0xffu)
    return (value % 1_000_000u).toString().padStart(6, '0')
  }

  fun encryptDek(
    walletDek: ByteArray,
    nonce: ByteArray,
    privateKey: PrivateKey,
    peerPublicKeyBase64Url: String,
    transcript: PairingTranscript,
  ): PairingEncryptedDek {
    val key = transferKey(privateKey, peerPublicKeyBase64Url, transcript)
    val encrypted = walletAesGcmEncrypt(key, nonce, transcript.canonicalJson().encodeToByteArray(), walletDek)
    return PairingEncryptedDek(
      encryptedDekPayload = walletBase64Encode(encrypted),
      encryptedDekPayloadNonce = walletBase64Encode(nonce),
      encryptedDekPayloadAad = transcript.hashBase64Url(),
    )
  }

  fun decryptDek(
    encryptedDekPayload: String,
    nonce: String,
    privateKey: PrivateKey,
    peerPublicKeyBase64Url: String,
    transcript: PairingTranscript,
  ): ByteArray {
    val key = transferKey(privateKey, peerPublicKeyBase64Url, transcript)
    return walletAesGcmDecrypt(
      key,
      walletBase64Decode(nonce),
      transcript.canonicalJson().encodeToByteArray(),
      walletBase64Decode(encryptedDekPayload),
    )
  }

  private fun transferKey(
    privateKey: PrivateKey,
    peerPublicKeyBase64Url: String,
    transcript: PairingTranscript,
  ): ByteArray =
    hkdf(
      secret = sharedSecret(privateKey, peerPublicKeyBase64Url),
      salt = walletBase64Decode(transcript.hashBase64Url()),
      info = "wallet-pairing:dek-transfer:v1".encodeToByteArray(),
      length = AES_256_KEY_BYTES,
    )

  private fun sharedSecret(privateKey: PrivateKey, peerPublicKeyBase64Url: String): ByteArray {
    val agreement = KeyAgreement.getInstance("X25519")
    agreement.init(privateKey)
    agreement.doPhase(publicKey(walletBase64Decode(peerPublicKeyBase64Url)), true)
    return agreement.generateSecret()
  }

  private fun publicKey(raw: ByteArray): PublicKey =
    KeyFactory.getInstance("X25519").generatePublic(XECPublicKeySpec(x25519, littleEndian(raw)))

  private fun rawPublicKey(publicKey: PublicKey): ByteArray {
    val key = publicKey as XECPublicKey
    val bigEndian = key.u.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
    return bigEndian.reversedArray().copyOf(32)
  }

  private fun littleEndian(raw: ByteArray): BigInteger =
    BigInteger(1, raw.reversedArray())

  private fun hkdf(secret: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
    val prk = hmac(salt, secret)
    val output = ByteArray(length)
    var previous = ByteArray(0)
    var offset = 0
    var counter = 1
    while (offset < length) {
      previous = hmac(prk, previous + info + byteArrayOf(counter.toByte()))
      val step = minOf(previous.size, length - offset)
      previous.copyInto(output, offset, 0, step)
      offset += step
      counter += 1
    }
    return output
  }

  private fun hmac(key: ByteArray, input: ByteArray): ByteArray =
    Mac.getInstance("HmacSHA256").run {
      init(SecretKeySpec(key, "HmacSHA256"))
      doFinal(input)
    }
}
