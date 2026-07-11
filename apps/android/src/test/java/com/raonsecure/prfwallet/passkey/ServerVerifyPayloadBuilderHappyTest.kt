package com.raonsecure.prfwallet.passkey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class ServerVerifyPayloadBuilderHappyTest {
  @Test
  fun registrationUsesOnlyAllowedWebAuthnFields() {
    val input =
      """
      {
        "id":"AA",
        "rawId":"AA",
        "type":"public-key",
        "authenticatorAttachment":"platform",
        "response":{
          "clientDataJSON":"AA",
          "attestationObject":"AA",
          "authenticatorData":"AA",
          "transports":["internal"],
          "publicKey":"AA",
          "publicKeyAlgorithm":-7,
          "ignoredResponseField":"ANDROID_UNKNOWN_RESPONSE_SENTINEL"
        },
        "clientExtensionResults":{
          "credProps":{"rk":true,"ignored":true},
          "hmacCreateSecret":false,
          "largeBlob":{"supported":true,"ignored":true},
          "prf":{"enabled":true,"ignored":true},
          "ignoredExtension":"ANDROID_UNKNOWN_EXTENSION_SENTINEL"
        },
        "ignoredTopLevel":"ANDROID_UNKNOWN_TOP_SENTINEL"
      }
      """.trimIndent()

    val output = ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.REGISTRATION)
    val json = JSONObject(output)
    val response = json.getJSONObject("response")
    val extensions = json.getJSONObject("clientExtensionResults")
    val prf = extensions.getJSONObject("prf")

    assertEquals("AA", json.getString("id"))
    assertEquals("AA", json.getString("rawId"))
    assertEquals("public-key", json.getString("type"))
    assertEquals("AA", response.getString("attestationObject"))
    assertEquals(-7, response.getInt("publicKeyAlgorithm"))
    assertEquals(true, prf.getBoolean("enabled"))
    assertNull(json.opt("ignoredTopLevel"))
    assertNull(response.opt("ignoredResponseField"))
    assertNull(extensions.opt("ignoredExtension"))
    assertNull(prf.opt("ignored"))
    assertFalse(output.contains("ANDROID_UNKNOWN"))
    println("NATIVE_JSON_OBSERVABLE Android registration: $output")
  }

  @Test
  fun assertionUsesOnlyAllowedWebAuthnFields() {
    val input =
      """
      {
        "id":"AQ",
        "rawId":"AQ",
        "type":"public-key",
        "response":{
          "clientDataJSON":"AA",
          "authenticatorData":"AA",
          "signature":"AA",
          "userHandle":"AA",
          "attestationObject":"ANDROID_WRONG_CEREMONY_SENTINEL"
        },
        "clientExtensionResults":{"appid":false,"appidExclude":false,"prf":{"enabled":true}}
      }
      """.trimIndent()

    val output = ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.ASSERTION)
    val response = JSONObject(output).getJSONObject("response")

    assertEquals("AA", response.getString("signature"))
    assertEquals("AA", response.getString("userHandle"))
    assertNull(response.opt("attestationObject"))
    assertFalse(output.contains("ANDROID_WRONG_CEREMONY_SENTINEL"))
  }

  @Test
  fun registrationAcceptsExactSupportedIntegerAlgorithms() {
    listOf(-7, -8).forEach { algorithm ->
      val input =
        """
        {
          "id":"AA",
          "rawId":"AA",
          "type":"public-key",
          "response":{
            "clientDataJSON":"AA",
            "attestationObject":"AA",
            "publicKeyAlgorithm":$algorithm
          }
        }
        """.trimIndent()
      val output = ServerVerifyPayloadBuilder().build(input, ServerVerifyCeremony.REGISTRATION)
      val response = JSONObject(output).getJSONObject("response")
      assertEquals(algorithm, response.getInt("publicKeyAlgorithm"))
    }
  }
}
