package com.raonsecure.prfwallet.passkey

import java.util.Locale
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

internal object ServerVerifyFields {
  fun requiredObject(source: JSONObject, key: String, path: String): JSONObject =
    source.opt(key) as? JSONObject ?: invalidServerField(path)

  fun requiredString(source: JSONObject, key: String, path: String): String {
    val value = source.opt(key) as? String ?: invalidServerField(path)
    if (value.isEmpty()) invalidServerField(path)
    return value
  }

  fun optionalString(
    source: JSONObject,
    key: String,
    path: String,
    omitNull: Boolean = false,
  ): String? {
    if (!source.has(key)) return null
    if (omitNull && source.isNull(key)) return null
    return requiredString(source, key, path)
  }

  fun copyOptionalString(
    source: JSONObject,
    key: String,
    path: String,
    destination: JSONObject,
    omitNull: Boolean = false,
  ) {
    optionalString(source, key, path, omitNull)?.let { destination.put(key, it) }
  }

  fun copyOptionalBoolean(
    source: JSONObject,
    key: String,
    path: String,
    destination: JSONObject,
  ) {
    if (!source.has(key)) return
    val value = source.opt(key) as? Boolean ?: invalidServerField(path)
    destination.put(key, value)
  }
}

internal object ServerVerifyInputGuard {
  fun parse(json: String): JSONObject =
    try {
      JSONObject(json)
    } catch (_: JSONException) {
      throw ServerVerifyPayloadException(ServerVerifyPayloadErrorCode.INVALID_JSON, "$")
    }

  fun validateSecrets(value: Any?) {
    scan(value, "$", depth = 1, budget = ScanBudget())
  }

  private fun scan(value: Any?, path: String, depth: Int, budget: ScanBudget) {
    budget.visitedNodes += 1
    if (depth > 32 || budget.visitedNodes > 4_096) {
      throw ServerVerifyPayloadException(ServerVerifyPayloadErrorCode.REQUEST_TOO_COMPLEX, "$")
    }
    when (value) {
      is JSONObject -> value.keys().forEach { key ->
        val childPath = "$path.$key"
        if (isForbiddenSecretKey(key)) {
          throw ServerVerifyPayloadException(
            ServerVerifyPayloadErrorCode.FORBIDDEN_LOCAL_SECRET,
            childPath,
          )
        }
        scan(value.opt(key), childPath, depth + 1, budget)
      }
      is JSONArray -> for (index in 0 until value.length()) {
        scan(value.opt(index), "$path[$index]", depth + 1, budget)
      }
    }
  }

  private fun isForbiddenSecretKey(key: String): Boolean {
    val normalized = key.lowercase(Locale.ROOT).filter(Char::isLetterOrDigit)
    return normalized in FORBIDDEN_SECRET_KEYS ||
      "prfoutput" in normalized ||
      normalized.startsWith("rawprf") ||
      normalized == "rawdek" ||
      normalized.startsWith("kek") ||
      normalized.endsWith("kek") ||
      "walletdek" in normalized ||
      "plaintext" in normalized ||
      normalized.startsWith("seedphrase") ||
      normalized.startsWith("seedwords") ||
      "recoverysecret" in normalized ||
      normalized.startsWith("recoveryseed")
  }

  private class ScanBudget(var visitedNodes: Int = 0)

  private val FORBIDDEN_SECRET_KEYS =
    setOf(
      "prfoutput",
      "rawprfoutput",
      "kek",
      "walletkek",
      "walletdek",
      "plaintext",
      "walletplaintext",
      "seed",
      "seedphrase",
      "recoverysecret",
      "recoveryseed",
    )
}
