package com.raonsecure.prfwallet.passkey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ServerVerifyPayloadBuilderForbiddenFieldsTest {
  @Test
  fun prfResultsAndTheirValuesAreStripped() {
    val input =
      assertionJson(
        """"clientExtensionResults":{"prf":{"enabled":true,"results":{"first":"ANDROID_PRF_FIRST_SENTINEL","second":"ANDROID_PRF_SECOND_SENTINEL"}}}""",
      )

    val output = ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.ASSERTION)
    val prf =
      JSONObject(output)
        .getJSONObject("clientExtensionResults")
        .getJSONObject("prf")

    assertEquals(true, prf.getBoolean("enabled"))
    assertNull(prf.opt("results"))
    assertFalse(output.contains("ANDROID_PRF_FIRST_SENTINEL"))
    assertFalse(output.contains("ANDROID_PRF_SECOND_SENTINEL"))
    println("NATIVE_JSON_OBSERVABLE Android forbidden: $output")
  }

  @Test
  fun normalizedForbiddenLocalSecretKeysAreRejectedAtAnyDepth() {
    val forbiddenKeys =
      listOf(
        "prfOutput",
        "PRF-output",
        "prf_output_bytes",
        "kek",
        "K_E_K",
        "local-KEK",
        "walletKek",
        "rawDEK",
        "walletDEK",
        "Wallet-DEK",
        "wallet_DEK_bytes",
        "plaintext",
        "plaintext-wallet",
        "walletPlaintext",
        "wallet_plaintext_bytes",
        "seed",
        "seed-words",
        "recoverySecret",
        "Recovery Secret",
        "recovery_secret_bytes",
      )

    forbiddenKeys.forEach { key ->
      val input = assertionJson(""""metadata":{"nested":[{"$key":"ANDROID_LOCAL_SECRET_SENTINEL"}]}""")
      val error =
        assertThrows(ServerVerifyPayloadException::class.java) {
          ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.ASSERTION)
        }
      assertEquals(ServerVerifyPayloadErrorCode.FORBIDDEN_LOCAL_SECRET, error.code)
    }
  }

  @Test
  fun forbiddenSecretInsidePrfResultsIsRejected() {
    val input =
      assertionJson(
        """"clientExtensionResults":{"prf":{"results":{"first":"safe-to-strip","kek":"ANDROID_KEK_SENTINEL"}}}""",
      )

    val error =
      assertThrows(ServerVerifyPayloadException::class.java) {
        ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.ASSERTION)
      }

    assertEquals(ServerVerifyPayloadErrorCode.FORBIDDEN_LOCAL_SECRET, error.code)
  }

  @Test
  fun unknownFieldValueCannotEscapeTheAllowlist() {
    val input =
      assertionJson(
        """"telemetry":{"note":"ANDROID_UNKNOWN_SECRET_MARKER","deep":[{"value":"ANDROID_DEEP_MARKER"}]}""",
      )

    val output = ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.ASSERTION)

    assertFalse(output.contains("ANDROID_UNKNOWN_SECRET_MARKER"))
    assertFalse(output.contains("ANDROID_DEEP_MARKER"))
  }

  @Test
  fun malformedNestedPrfExtensionIsRejected() {
    val input = assertionJson(""""clientExtensionResults":{"prf":[{"enabled":true}]}""")

    val error =
      assertThrows(ServerVerifyPayloadException::class.java) {
        ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.ASSERTION)
      }

    assertEquals(ServerVerifyPayloadErrorCode.INVALID_FIELD, error.code)
    assertEquals("$.clientExtensionResults.prf", error.path)
  }

  @Test
  fun publicKeyAlgorithmRejectsLossyOrNonCanonicalNumbers() {
    val invalidLiterals =
      listOf(
        "18446744073709551609",
        "18446744073709551608",
        "9223372036854775808",
        "-9223372036854775809",
        "-9",
        "0",
        "7",
        "-7.0",
        "-8.0",
        "-7e0",
        "-8E+0",
        "-7.5",
        "true",
        "\"-7\"",
        "null",
      )

    invalidLiterals.forEach { literal ->
      val error =
        assertThrows(ServerVerifyPayloadException::class.java) {
          ServerVerifyPayloadBuilder().build(
            registrationJson(literal),
            ServerVerifyCeremony.REGISTRATION,
          )
        }
      assertEquals(ServerVerifyPayloadErrorCode.INVALID_FIELD, error.code)
      assertEquals("$.response.publicKeyAlgorithm", error.path)
    }

    val parsedType =
      JSONObject("""{"value":18446744073709551609}""").get("value").javaClass.name
    println(
      "NUMERIC_OVERFLOW_OBSERVABLE Android rejected=${invalidLiterals.size} parsedType=$parsedType",
    )
  }

  @Test
  fun publicKeyAlgorithmRejectsDuplicateAndInvalidJsonNumbers() {
    val duplicate =
      """
      {
        "id":"AA",
        "rawId":"AA",
        "type":"public-key",
        "response":{
          "clientDataJSON":"AA",
          "attestationObject":"AA",
          "publicKeyAlgorithm":-7,
          "publicKeyAlgorithm":-8
        }
      }
      """.trimIndent()
    val duplicateError =
      assertThrows(ServerVerifyPayloadException::class.java) {
        ServerVerifyPayloadBuilder().build(duplicate, ServerVerifyCeremony.REGISTRATION)
      }
    assertEquals(ServerVerifyPayloadErrorCode.INVALID_JSON, duplicateError.code)
    assertEquals("$", duplicateError.path)

    val invalidFieldInputs =
      listOf(
        registrationJson("NaN"),
        registrationJson("Infinity"),
        registrationJson("-Infinity"),
        registrationJson("-07"),
      )

    invalidFieldInputs.forEach { input ->
      val error =
        assertThrows(ServerVerifyPayloadException::class.java) {
          ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.REGISTRATION)
        }
      assertEquals(ServerVerifyPayloadErrorCode.INVALID_FIELD, error.code)
      assertEquals("$.response.publicKeyAlgorithm", error.path)
    }
  }

  private fun assertionJson(extra: String): String =
    """
    {
      "id":"AA",
      "rawId":"AA",
      "type":"public-key",
      "response":{"clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"},
      $extra
    }
    """.trimIndent()

  private fun registrationJson(publicKeyAlgorithm: String): String =
    """
    {
      "id":"AA",
      "rawId":"AA",
      "type":"public-key",
      "response":{
        "clientDataJSON":"AA",
        "attestationObject":"AA",
        "publicKeyAlgorithm":$publicKeyAlgorithm
      }
    }
    """.trimIndent()
}
