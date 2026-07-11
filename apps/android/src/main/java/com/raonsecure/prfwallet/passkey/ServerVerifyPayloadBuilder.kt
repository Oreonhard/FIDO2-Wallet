package com.raonsecure.prfwallet.passkey

import org.json.JSONArray
import org.json.JSONObject

class ServerVerifyPayloadBuilder {
  fun build(
    credentialJson: String,
    ceremony: ServerVerifyCeremony,
  ): String {
    val credential = ServerVerifyInputGuard.parse(credentialJson)
    ServerVerifyInputGuard.validateSecrets(credential)
    val payload =
      JSONObject()
        .put("id", ServerVerifyFields.requiredString(credential, "id", "$.id"))
        .put("rawId", ServerVerifyFields.requiredString(credential, "rawId", "$.rawId"))
        .put("type", publicKeyType(credential))
        .put("response", responsePayload(credential, ceremony))

    ServerVerifyFields.optionalString(
      credential,
      "authenticatorAttachment",
      "$.authenticatorAttachment",
    )?.let { attachment ->
      if (attachment != "platform" && attachment != "cross-platform") {
        invalidServerField("$.authenticatorAttachment")
      }
      payload.put("authenticatorAttachment", attachment)
    }
    ServerVerifyExtensionSanitizer.sanitize(credential)?.let { extensions ->
      if (extensions.length() > 0) payload.put("clientExtensionResults", extensions)
    }

    ServerVerifyInputGuard.validateSecrets(payload)
    return payload.toString()
  }

  private fun publicKeyType(credential: JSONObject): String {
    val type = ServerVerifyFields.requiredString(credential, "type", "$.type")
    if (type != "public-key") invalidServerField("$.type")
    return type
  }

  private fun responsePayload(
    credential: JSONObject,
    ceremony: ServerVerifyCeremony,
  ): JSONObject {
    val response = ServerVerifyFields.requiredObject(credential, "response", "$.response")
    return when (ceremony) {
      ServerVerifyCeremony.REGISTRATION -> registrationResponse(response)
      ServerVerifyCeremony.ASSERTION -> assertionResponse(response)
    }
  }

  private fun registrationResponse(response: JSONObject): JSONObject {
    val allowed =
      JSONObject()
        .put(
          "clientDataJSON",
          ServerVerifyFields.requiredString(
            response,
            "clientDataJSON",
            "$.response.clientDataJSON",
          ),
        )
        .put(
          "attestationObject",
          ServerVerifyFields.requiredString(
            response,
            "attestationObject",
            "$.response.attestationObject",
          ),
        )
    ServerVerifyFields.copyOptionalString(
      response,
      "authenticatorData",
      "$.response.authenticatorData",
      allowed,
    )
    ServerVerifyFields.copyOptionalString(
      response,
      "publicKey",
      "$.response.publicKey",
      allowed,
    )
    copyAlgorithm(response, allowed)
    copyTransports(response, allowed)
    return allowed
  }

  private fun assertionResponse(response: JSONObject): JSONObject =
    JSONObject()
      .put(
        "clientDataJSON",
        ServerVerifyFields.requiredString(response, "clientDataJSON", "$.response.clientDataJSON"),
      )
      .put(
        "authenticatorData",
        ServerVerifyFields.requiredString(
          response,
          "authenticatorData",
          "$.response.authenticatorData",
        ),
      )
      .put(
        "signature",
        ServerVerifyFields.requiredString(response, "signature", "$.response.signature"),
      )
      .also { allowed ->
        ServerVerifyFields.copyOptionalString(
          response,
          "userHandle",
          "$.response.userHandle",
          allowed,
          omitNull = true,
        )
      }

  private fun copyAlgorithm(response: JSONObject, allowed: JSONObject) {
    if (!response.has("publicKeyAlgorithm")) return
    val value = response.opt("publicKeyAlgorithm")
    val algorithm =
      when (value) {
        is Int -> value
        is Long -> value.toInt().takeIf { it.toLong() == value }
        else -> null
      } ?: invalidServerField("$.response.publicKeyAlgorithm")
    if (algorithm != -7 && algorithm != -8) {
      invalidServerField("$.response.publicKeyAlgorithm")
    }
    allowed.put("publicKeyAlgorithm", algorithm)
  }

  private fun copyTransports(response: JSONObject, allowed: JSONObject) {
    if (!response.has("transports")) return
    val transports = response.opt("transports") as? JSONArray
      ?: invalidServerField("$.response.transports")
    val sanitized = JSONArray()
    for (index in 0 until transports.length()) {
      val transport = transports.opt(index) as? String
        ?: invalidServerField("$.response.transports[$index]")
      if (transport !in ALLOWED_TRANSPORTS) {
        invalidServerField("$.response.transports[$index]")
      }
      sanitized.put(transport)
    }
    allowed.put("transports", sanitized)
  }

  private companion object {
    val ALLOWED_TRANSPORTS =
      setOf("ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb")
  }
}
