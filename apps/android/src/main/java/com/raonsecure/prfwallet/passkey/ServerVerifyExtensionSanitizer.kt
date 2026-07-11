package com.raonsecure.prfwallet.passkey

import org.json.JSONObject

internal object ServerVerifyExtensionSanitizer {
  fun sanitize(credential: JSONObject): JSONObject? {
    if (!credential.has("clientExtensionResults")) return null
    val extensions =
      ServerVerifyFields.requiredObject(
        credential,
        "clientExtensionResults",
        "$.clientExtensionResults",
      )
    val allowed = JSONObject()
    ServerVerifyFields.copyOptionalBoolean(
      extensions,
      "appid",
      "$.clientExtensionResults.appid",
      allowed,
    )
    ServerVerifyFields.copyOptionalBoolean(
      extensions,
      "appidExclude",
      "$.clientExtensionResults.appidExclude",
      allowed,
    )
    ServerVerifyFields.copyOptionalBoolean(
      extensions,
      "hmacCreateSecret",
      "$.clientExtensionResults.hmacCreateSecret",
      allowed,
    )
    booleanObject(
      extensions,
      "credProps",
      setOf("rk"),
      "$.clientExtensionResults.credProps",
    )?.let { allowed.put("credProps", it) }
    booleanObject(
      extensions,
      "largeBlob",
      setOf("supported", "written"),
      "$.clientExtensionResults.largeBlob",
    )?.let { allowed.put("largeBlob", it) }
    booleanObject(
      extensions,
      "prf",
      setOf("enabled"),
      "$.clientExtensionResults.prf",
    )?.let { allowed.put("prf", it) }
    return allowed
  }

  private fun booleanObject(
    parent: JSONObject,
    key: String,
    allowedKeys: Set<String>,
    path: String,
  ): JSONObject? {
    if (!parent.has(key)) return null
    val nested = ServerVerifyFields.requiredObject(parent, key, path)
    return JSONObject().also { allowed ->
      allowedKeys.forEach { allowedKey ->
        ServerVerifyFields.copyOptionalBoolean(
          nested,
          allowedKey,
          "$path.$allowedKey",
          allowed,
        )
      }
    }
  }
}
