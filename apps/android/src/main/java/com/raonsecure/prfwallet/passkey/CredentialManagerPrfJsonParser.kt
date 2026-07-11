package com.raonsecure.prfwallet.passkey

import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.json.JSONObject

internal object CredentialManagerPrfJson {
  fun requireValidAssertionRequest(
    request: PasskeyPrfRequest,
    requestJson: String,
  ) {
    parseBoundary(PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS) {
      val root = JSONObject(requestJson)
      requireExactKeys(root, setOf("challenge", "rpId", "allowCredentials", "extensions"), PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      val rpId = request.rpId.requireRequestValue()
      val challenge = request.challengeBase64Url.requireRequestValue()
      requireString(root, "rpId", PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS, rpId)
      requireString(root, "challenge", PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS, challenge)

      val allowed = requireArray(root, "allowCredentials", PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      if (allowed.length() != 1) invalidRequest()
      val credential = allowed.opt(0) as? JSONObject ?: invalidRequest()
      requireExactKeys(credential, setOf("type", "id"), PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      requireString(credential, "type", PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS, "public-key")
      requireString(credential, "id", PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS, request.credentialId)

      val extensions = requireObject(root, "extensions", PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      requireExactKeys(extensions, setOf("prf"), PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      val prf = requireObject(extensions, "prf", PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      requireExactKeys(prf, setOf("evalByCredential"), PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      val evaluations = requireObject(prf, "evalByCredential", PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      requireExactKeys(evaluations, setOf(request.credentialId), PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      val evaluation =
        requireObject(evaluations, request.credentialId, PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      requireExactKeys(evaluation, setOf("first"), PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      requireString(
        evaluation,
        "first",
        PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS,
        request.inputBase64Url,
      )
    }
  }

  fun deriveLocalKey(
    authenticationResponseJson: String,
    credentialId: String,
    parameters: PrfKeyDerivationParameters,
  ): LocalDerivedKey {
    val prfOutput =
      parseBoundary(PasskeyPrfProviderError.PRF_NOT_RETURNED) {
        requireFirstPrfResult(authenticationResponseJson, credentialId)
      }
    return deriveLocalKeyFromPrfOutput(prfOutput, parameters)
  }

  fun detectRegistrationCapability(registrationResponseJson: String): PasskeyPrfCapability =
    try {
      val root = JSONObject(registrationResponseJson)
      val extensions = root.opt("clientExtensionResults") as? JSONObject
      val prf = extensions?.opt("prf") as? JSONObject
      if (prf?.opt("enabled") == true) {
        PasskeyPrfCapability.REQUIRES_ASSERTION_RESULT
      } else {
        PasskeyPrfCapability.UNSUPPORTED
      }
    } catch (_: Exception) {
      PasskeyPrfCapability.UNSUPPORTED
    }

  private fun requireFirstPrfResult(
    authenticationResponseJson: String,
    credentialId: String,
  ): ByteArray {
    val root = JSONObject(authenticationResponseJson)
    requireString(root, "id", PasskeyPrfProviderError.PRF_NOT_RETURNED, credentialId)
    requireString(root, "rawId", PasskeyPrfProviderError.PRF_NOT_RETURNED, credentialId)
    requireString(root, "type", PasskeyPrfProviderError.PRF_NOT_RETURNED, "public-key")
    val extensions = requireObject(root, "clientExtensionResults", PasskeyPrfProviderError.PRF_NOT_RETURNED)
    val prf = requireObject(extensions, "prf", PasskeyPrfProviderError.PRF_NOT_RETURNED)
    requireExactKeys(prf, setOf("results"), PasskeyPrfProviderError.PRF_NOT_RETURNED)
    val results = requireObject(prf, "results", PasskeyPrfProviderError.PRF_NOT_RETURNED)
    requireExactKeys(results, setOf("first"), PasskeyPrfProviderError.PRF_NOT_RETURNED)
    val first = requireString(results, "first", PasskeyPrfProviderError.PRF_NOT_RETURNED)
    val decoded = Base64.getUrlDecoder().decode(first)
    if (
      first.contains('=') ||
        decoded.size != 32 ||
        Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) != first
    ) {
      decoded.fill(0)
      invalidResponse()
    }
    return decoded
  }

  private inline fun <T> parseBoundary(
    code: PasskeyPrfProviderError,
    block: () -> T,
  ): T =
    try {
      block()
    } catch (error: PasskeyPrfProviderException) {
      throw error
    } catch (_: Exception) {
      throw PasskeyPrfProviderException(code)
    }

  private fun String?.requireRequestValue(): String =
    takeUnless(String?::isNullOrEmpty) ?: invalidRequest()

  private fun requireObject(
    source: JSONObject,
    name: String,
    code: PasskeyPrfProviderError,
  ): JSONObject = source.opt(name) as? JSONObject ?: throw PasskeyPrfProviderException(code)

  private fun requireArray(
    source: JSONObject,
    name: String,
    code: PasskeyPrfProviderError,
  ): JSONArray = source.opt(name) as? JSONArray ?: throw PasskeyPrfProviderException(code)

  private fun requireString(
    source: JSONObject,
    name: String,
    code: PasskeyPrfProviderError,
    expected: String? = null,
  ): String {
    val value = source.opt(name) as? String
    if (value.isNullOrEmpty() || (expected != null && value != expected)) {
      throw PasskeyPrfProviderException(code)
    }
    return value
  }

  private fun requireExactKeys(
    source: JSONObject,
    expected: Set<String>,
    code: PasskeyPrfProviderError,
  ) {
    if (source.keys().asSequence().toSet() != expected) {
      throw PasskeyPrfProviderException(code)
    }
  }

  private fun deriveLocalKeyFromPrfOutput(
    prfOutput: ByteArray,
    parameters: PrfKeyDerivationParameters,
  ): LocalDerivedKey {
    val requestedSalt = parameters.saltCopy()
    val salt = if (requestedSalt.isEmpty()) ByteArray(32) else requestedSalt
    val info = parameters.infoCopy()
    var pseudorandomKey: ByteArray? = null
    return try {
      if (prfOutput.size != 32 || parameters.outputByteCount !in 16..64 || info.isEmpty()) {
        throw PasskeyPrfProviderException(PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
      }
      pseudorandomKey = hmac(salt, prfOutput)
      val keyBytes = hkdfExpand(pseudorandomKey, info, parameters.outputByteCount)
      try {
        LocalDerivedKey(SecretKeySpec(keyBytes, "AES"))
      } finally {
        keyBytes.fill(0)
      }
    } finally {
      requestedSalt.fill(0)
      salt.fill(0)
      info.fill(0)
      pseudorandomKey?.fill(0)
      prfOutput.fill(0)
    }
  }

  private fun hkdfExpand(
    key: ByteArray,
    info: ByteArray,
    outputByteCount: Int,
  ): ByteArray {
    val output = ByteArray(outputByteCount)
    var previous = ByteArray(0)
    var offset = 0
    var counter = 1
    while (offset < outputByteCount) {
      val blockInput = ByteArray(previous.size + info.size + 1)
      previous.copyInto(blockInput)
      info.copyInto(blockInput, previous.size)
      blockInput[blockInput.lastIndex] = counter.toByte()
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
    Mac.getInstance("HmacSHA256").run {
      init(SecretKeySpec(key, "HmacSHA256"))
      doFinal(data)
    }

  private fun invalidRequest(): Nothing =
    throw PasskeyPrfProviderException(PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)

  private fun invalidResponse(): Nothing =
    throw PasskeyPrfProviderException(PasskeyPrfProviderError.PRF_NOT_RETURNED)
}
