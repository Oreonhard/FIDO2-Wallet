package com.raonsecure.prfwallet.passkey

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.json.JSONObject

private const val TEST_RP_ID = "wallet.example"
private const val TEST_CHALLENGE = "dGVzdC1jaGFsbGVuZ2U"
private const val TEST_USER_VERIFICATION = "required"

class CredentialManagerPrfProviderTest {
  @Test
  fun adapterDerivesLocalKeyFromCredentialManagerPrfJsonWithoutExposingRawBytes() = runTest {
    val fixture = WalletCryptoFixture.load()
    val requestJson = requestJson(fixture)
    val gateway = FakeCredentialManagerGateway(authenticationJson(fixture, includePrf = true))
    val provider = CredentialManagerPasskeyPrfProvider(gateway)

    val key =
      provider.deriveLocalKey(
        assertionRequest(fixture, requestJson),
        PrfKeyDerivationParameters(
          salt = decode("Cr6c5m-bF8p8mXfvRhZKhPF4-CLk2Ig0sF_ltDPCSwY"),
          info = fixture.expectedKdfInfo.encodeToByteArray(),
        ),
      )

    val proof = "credential-manager-prf-proof".encodeToByteArray()
    val expected =
      Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(fixture.expectedKek, "HmacSHA256"))
        doFinal(proof)
      }
    assertArrayEquals(expected, key.authenticate(proof))
    assertEquals(requestJson, gateway.lastRequestJson)
    assertFalse(key.toString().contains(fixture.prfOutputBase64Url))
    println("CREDENTIAL_MANAGER_OBSERVABLE Android derivedLocalKeyBytes=${expected.size}")
  }

  @Test
  fun missingPrfResultFailsAsUnsupportedCapability() = runTest {
    val fixture = WalletCryptoFixture.load()
    val provider =
      CredentialManagerPasskeyPrfProvider(
        gateway = FakeCredentialManagerGateway(authenticationJson(fixture, includePrf = false)),
        capability = PasskeyPrfCapability.REQUIRES_ASSERTION_RESULT,
      )

    val error = captureProviderError {
      provider.deriveLocalKey(
        assertionRequest(fixture, requestJson(fixture)),
        PrfKeyDerivationParameters(salt = ByteArray(32), info = fixture.expectedKdfInfo.encodeToByteArray()),
      )
    }

    assertEquals(PasskeyPrfProviderError.PRF_NOT_RETURNED, error.code)
    println("CREDENTIAL_MANAGER_OBSERVABLE Android missingPrf=${error.code}")
  }

  @Test
  fun malformedResponseBoundariesFailClosedWithTypedError() = runTest {
    val fixture = WalletCryptoFixture.load()
    val cases =
      mapOf(
        "malformed_json" to "{",
        "invalid_base64" to authenticationJsonWithResults(fixture, "\"first\":\"***\""),
        "numeric_first" to authenticationJsonWithResults(fixture, "\"first\":123"),
        "padded_base64" to authenticationJsonWithResults(fixture, "\"first\":\"${fixture.prfOutputBase64Url}=\""),
        "wrong_length" to authenticationJsonWithResults(fixture, "\"first\":\"AA\""),
        "id_mismatch" to authenticationJson(fixture, true).replace("\"id\":\"${fixture.credentialId}\"", "\"id\":\"other\""),
        "raw_id_mismatch" to authenticationJson(fixture, true).replace("\"rawId\":\"${fixture.credentialId}\"", "\"rawId\":\"other\""),
        "unknown_result" to authenticationJsonWithResults(fixture, "\"first\":\"${fixture.prfOutputBase64Url}\",\"other\":true"),
        "both_first_and_second" to
          authenticationJsonWithResults(
            fixture,
            "\"first\":\"${fixture.prfOutputBase64Url}\",\"second\":\"${fixture.prfOutputBase64Url}\"",
          ),
      )

    cases.forEach { (caseName, responseJson) ->
      val error =
        providerError(
          fixture = fixture,
          gateway = FakeCredentialManagerGateway(responseJson),
          requestJson = requestJson(fixture),
        )
      assertEquals("$caseName must fail through the provider boundary", PasskeyPrfProviderError.PRF_NOT_RETURNED, error.code)
    }
  }

  @Test
  fun suppliedRequestJsonMustMatchCredentialAndPrfInputExactly() = runTest {
    val fixture = WalletCryptoFixture.load()
    val cases =
      mapOf(
        "request_input_mismatch" to requestJson(fixture, first = "d3Jvbmc"),
        "extra_credential" to requestJson(fixture, extraCredential = true),
        "missing_rp_id" to requestJson(fixture, includeRpId = false),
        "missing_challenge" to requestJson(fixture, includeChallenge = false),
        "missing_user_verification" to requestJson(fixture, includeUserVerification = false),
        "allow_credentials_mismatch" to requestJson(fixture, allowedCredentialId = "other-credential"),
        "unexpected_prf_key" to requestJson(fixture, includeUnknownPrfKey = true),
        "unexpected_second" to requestJson(fixture, includeSecond = true),
      )

    cases.forEach { (caseName, requestJson) ->
      val gateway = FakeCredentialManagerGateway(authenticationJson(fixture, includePrf = true))
      val error = providerError(fixture, gateway, requestJson)
      assertEquals(
        "$caseName must fail before Credential Manager",
        PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS,
        error.code,
      )
      assertEquals("$caseName reached Credential Manager", 0, gateway.getCalls)
    }
  }

  @Test
  fun registrationJsonDetectsPrfCapability() {
    val fixture = WalletCryptoFixture.load()

    assertEquals(
      PasskeyPrfCapability.REQUIRES_ASSERTION_RESULT,
      CredentialManagerPrfJson.detectRegistrationCapability(registrationJson(fixture, enabled = true)),
    )
    assertEquals(
      PasskeyPrfCapability.UNSUPPORTED,
      CredentialManagerPrfJson.detectRegistrationCapability(registrationJson(fixture, enabled = false)),
    )
  }
}

private class FakeCredentialManagerGateway(
  private val authenticationJson: String,
) : CredentialManagerGateway {
  var getCalls: Int = 0
    private set
  var lastRequestJson: String? = null
    private set

  override suspend fun getPublicKeyCredential(requestJson: String): String {
    getCalls += 1
    lastRequestJson = requestJson
    return authenticationJson
  }

  override suspend fun createPublicKeyCredential(requestJson: String): String =
    error("not used by this test")
}

private suspend fun captureProviderError(
  block: suspend () -> Unit,
): PasskeyPrfProviderException =
  try {
    block()
    throw AssertionError("expected PasskeyPrfProviderException")
  } catch (error: PasskeyPrfProviderException) {
    error
  }

private suspend fun providerError(
  fixture: WalletCryptoFixture,
  gateway: FakeCredentialManagerGateway,
  requestJson: String,
): PasskeyPrfProviderException {
  val provider = CredentialManagerPasskeyPrfProvider(gateway)
  return captureProviderError {
    provider.deriveLocalKey(
      assertionRequest(fixture, requestJson),
      PrfKeyDerivationParameters(ByteArray(32), fixture.expectedKdfInfo.encodeToByteArray()),
    )
  }
}

private fun assertionRequest(
  fixture: WalletCryptoFixture,
  requestJson: String,
): PasskeyPrfRequest =
  PasskeyPrfRequest(
    credentialId = fixture.credentialId,
    inputBase64Url = fixture.expectedPrfInput,
    requestJson = requestJson,
    rpId = TEST_RP_ID,
    challengeBase64Url = TEST_CHALLENGE,
    userVerification = TEST_USER_VERIFICATION,
  )

private fun requestJson(
  fixture: WalletCryptoFixture,
  first: String = fixture.expectedPrfInput,
  extraCredential: Boolean = false,
  includeRpId: Boolean = true,
  includeChallenge: Boolean = true,
  includeUserVerification: Boolean = true,
  allowedCredentialId: String = fixture.credentialId,
  includeUnknownPrfKey: Boolean = false,
  includeSecond: Boolean = false,
): String {
  val evaluation = JSONObject().put("first", first)
  if (includeSecond) evaluation.put("second", first)
  val evalByCredential = JSONObject().put(fixture.credentialId, evaluation)
  if (extraCredential) evalByCredential.put("other-credential", JSONObject().put("first", first))
  val prf = JSONObject().put("evalByCredential", evalByCredential)
  if (includeUnknownPrfKey) prf.put("other", true)
  return JSONObject()
    .apply {
      if (includeChallenge) put("challenge", TEST_CHALLENGE)
      if (includeRpId) put("rpId", TEST_RP_ID)
      if (includeUserVerification) put("userVerification", TEST_USER_VERIFICATION)
    }
    .put(
      "allowCredentials",
      listOf(JSONObject().put("type", "public-key").put("id", allowedCredentialId)),
    )
    .put(
      "extensions",
      JSONObject().put("prf", prf),
    )
    .toString()
}

private fun authenticationJson(
  fixture: WalletCryptoFixture,
  includePrf: Boolean,
): String {
  val extensionJson =
    if (includePrf) {
      """"clientExtensionResults":{"prf":{"results":{"first":"${fixture.prfOutputBase64Url}"}}},"""
    } else {
      """"clientExtensionResults":{"prf":{"enabled":false}},"""
    }
  return """
    {
      "id":"${fixture.credentialId}",
      "rawId":"${fixture.credentialId}",
      "type":"public-key",
      $extensionJson
      "response":{"clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"}
    }
    """.trimIndent()
}

private fun authenticationJsonWithResults(
  fixture: WalletCryptoFixture,
  resultsMembers: String,
): String =
  """
  {
    "id":"${fixture.credentialId}",
    "rawId":"${fixture.credentialId}",
    "type":"public-key",
    "clientExtensionResults":{"prf":{"results":{$resultsMembers}}},
    "response":{"clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"}
  }
  """.trimIndent()

private fun registrationJson(
  fixture: WalletCryptoFixture,
  enabled: Boolean,
): String =
  """
  {
    "id":"${fixture.credentialId}",
    "rawId":"${fixture.credentialId}",
    "type":"public-key",
    "clientExtensionResults":{"prf":{"enabled":$enabled}},
    "response":{"clientDataJSON":"AA","attestationObject":"AA"}
  }
  """.trimIndent()
