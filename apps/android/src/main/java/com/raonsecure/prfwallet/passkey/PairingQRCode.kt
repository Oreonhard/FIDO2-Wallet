package com.raonsecure.prfwallet.passkey

import org.json.JSONObject

data class PairingQRCodePayload(
  val sessionId: String,
  val walletId: String,
  val walletVersion: Int,
  val d1EphemeralPublicKey: String,
  val d1DeviceName: String,
  val expiresAt: String,
) {
  fun canonicalJson(): String =
    "{\"d1DeviceName\":${JSONObject.quote(d1DeviceName)}," +
      "\"d1EphemeralPublicKey\":${JSONObject.quote(d1EphemeralPublicKey)}," +
      "\"expiresAt\":${JSONObject.quote(expiresAt)}," +
      "\"protocol\":\"wallet-pairing-qr:v1\"," +
      "\"sessionId\":${JSONObject.quote(sessionId)}," +
      "\"walletId\":${JSONObject.quote(walletId)}," +
      "\"walletVersion\":$walletVersion}"

  fun hashBase64Url(): String = walletBase64Encode(walletSha256(canonicalJson().encodeToByteArray()))
}
