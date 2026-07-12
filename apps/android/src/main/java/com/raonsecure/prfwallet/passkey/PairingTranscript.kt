package com.raonsecure.prfwallet.passkey

import org.json.JSONObject

data class PairingTranscript(
  val sessionId: String,
  val walletId: String,
  val walletVersion: Int,
  val d1EphemeralPublicKey: String,
  val d2EphemeralPublicKey: String,
  val d1DeviceName: String,
  val d2DeviceName: String,
  val newCredentialId: String? = null,
) {
  fun canonicalJson(): String {
    val credential = newCredentialId?.let { "\"newCredentialId\":${JSONObject.quote(it)}," } ?: ""
    return "{\"d1DeviceName\":${JSONObject.quote(d1DeviceName)}," +
      "\"d1EphemeralPublicKey\":${JSONObject.quote(d1EphemeralPublicKey)}," +
      "\"d2DeviceName\":${JSONObject.quote(d2DeviceName)}," +
      "\"d2EphemeralPublicKey\":${JSONObject.quote(d2EphemeralPublicKey)}," +
      credential +
      "\"protocol\":\"wallet-pairing:v1\"," +
      "\"sessionId\":${JSONObject.quote(sessionId)}," +
      "\"walletId\":${JSONObject.quote(walletId)}," +
      "\"walletVersion\":$walletVersion}"
  }

  fun hashBase64Url(): String = walletBase64Encode(walletSha256(canonicalJson().encodeToByteArray()))
}
