package com.raonsecure.prfwallet.passkey

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal class FakePasskeyPrfProvider(
  fixtureOutput: ByteArray,
) : PasskeyPrfProvider {
  private val fixtureOutput = fixtureOutput.copyOf()

  override suspend fun prfCapability(rpId: String): PasskeyPrfCapability =
    PasskeyPrfCapability.SUPPORTED

  override suspend fun deriveLocalKey(
    request: PasskeyPrfRequest,
    parameters: PrfKeyDerivationParameters,
  ): LocalDerivedKey {
    val salt = parameters.saltCopy().ifEmptyCopy(HASH_BYTE_COUNT)
    val info = parameters.infoCopy()
    require(fixtureOutput.isNotEmpty() && parameters.outputByteCount in 16..64 && info.isNotEmpty())
    val pseudorandomKey = hmac(salt, fixtureOutput)
    return try {
      val keyBytes = expand(pseudorandomKey, info, parameters.outputByteCount)
      val key = SecretKeySpec(keyBytes, AES)
      keyBytes.fill(0)
      LocalDerivedKey(key)
    } finally {
      salt.fill(0)
      info.fill(0)
      pseudorandomKey.fill(0)
    }
  }

  private fun expand(key: ByteArray, info: ByteArray, outputByteCount: Int): ByteArray {
    val output = ByteArray(outputByteCount)
    var previous = ByteArray(0)
    var offset = 0
    var counter = 1
    while (offset < outputByteCount) {
      val blockInput = previous + info + byteArrayOf(counter.toByte())
      previous.fill(0)
      previous = hmac(key, blockInput)
      blockInput.fill(0)
      val count = minOf(previous.size, outputByteCount - offset)
      previous.copyInto(output, destinationOffset = offset, endIndex = count)
      offset += count
      counter += 1
    }
    previous.fill(0)
    return output
  }

  private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
    Mac.getInstance(HMAC_SHA256).run {
      init(SecretKeySpec(key, HMAC_SHA256))
      doFinal(data)
    }

  private fun ByteArray.ifEmptyCopy(size: Int): ByteArray = if (isEmpty()) ByteArray(size) else this

  private companion object {
    const val AES = "AES"
    const val HASH_BYTE_COUNT = 32
    const val HMAC_SHA256 = "HmacSHA256"
  }
}
