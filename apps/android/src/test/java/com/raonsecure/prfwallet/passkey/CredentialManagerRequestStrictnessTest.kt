package com.raonsecure.prfwallet.passkey

import kotlinx.coroutines.test.runTest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

private const val STRICT_CREDENTIAL_ID = "cred_strict_01"
private const val STRICT_PRF_INPUT = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
private const val STRICT_RP_ID = "wallet.example"
private const val STRICT_CHALLENGE = "AA"

class CredentialManagerRequestStrictnessTest {
  @Test
  fun extraRootKeyIsRejectedBeforeCredentialManager() = runTest {
    assertRejectedBeforeGateway("extra_root_key") { root -> root.put("timeout", 30_000) }
  }

  @Test
  fun extraExtensionsKeyIsRejectedBeforeCredentialManager() = runTest {
    assertRejectedBeforeGateway("extra_extensions_key") { root ->
      root.getJSONObject("extensions").put("other", true)
    }
  }

  @Test
  fun extraAllowCredentialItemKeyIsRejectedBeforeCredentialManager() = runTest {
    assertRejectedBeforeGateway("extra_allow_credential_key") { root ->
      root
        .getJSONArray("allowCredentials")
        .getJSONObject(0)
        .put("transports", JSONArray().put("internal"))
    }
  }
}

private suspend fun assertRejectedBeforeGateway(
  caseName: String,
  mutate: (JSONObject) -> Unit,
) {
  val requestJson = strictRequestJson().also(mutate).toString()
  val gateway = StrictRequestGateway()
  val provider = CredentialManagerPasskeyPrfProvider(gateway)
  val error =
    try {
      provider.deriveLocalKey(
        PasskeyPrfRequest(
          credentialId = STRICT_CREDENTIAL_ID,
          inputBase64Url = STRICT_PRF_INPUT,
          requestJson = requestJson,
          rpId = STRICT_RP_ID,
          challengeBase64Url = STRICT_CHALLENGE,
        ),
        PrfKeyDerivationParameters(ByteArray(32), "strict-request".encodeToByteArray()),
      )
      throw AssertionError("$caseName unexpectedly succeeded")
    } catch (error: PasskeyPrfProviderException) {
      error
    }

  assertEquals("$caseName reached Credential Manager", 0, gateway.getCalls)
  assertEquals(
    "$caseName must use the typed request boundary",
    PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS,
    error.code,
  )
  println("REQUEST_STRICTNESS_OBSERVABLE Android case=$caseName code=${error.code} gatewayCalls=${gateway.getCalls}")
}

private fun strictRequestJson(): JSONObject =
  JSONObject()
    .put("challenge", STRICT_CHALLENGE)
    .put("rpId", STRICT_RP_ID)
    .put(
      "allowCredentials",
      JSONArray().put(JSONObject().put("type", "public-key").put("id", STRICT_CREDENTIAL_ID)),
    )
    .put(
      "extensions",
      JSONObject()
        .put(
          "prf",
          JSONObject()
            .put(
              "evalByCredential",
              JSONObject().put(STRICT_CREDENTIAL_ID, JSONObject().put("first", STRICT_PRF_INPUT)),
            ),
        ),
    )

private class StrictRequestGateway : CredentialManagerGateway {
  var getCalls: Int = 0
    private set

  override suspend fun getPublicKeyCredential(requestJson: String): String {
    getCalls += 1
    return "{}"
  }

  override suspend fun createPublicKeyCredential(requestJson: String): String =
    error("not used by this test")
}
