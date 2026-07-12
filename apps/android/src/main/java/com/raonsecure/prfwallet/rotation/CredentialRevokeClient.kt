package com.raonsecure.prfwallet.rotation

import org.json.JSONException
import org.json.JSONObject

private const val LIMITATION =
  "server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"

enum class CredentialRevokeReason(
  val wireValue: String,
) {
  USER_REQUEST("user_request"),
  DEVICE_LOST("device_lost"),
  COMPROMISED("compromised"),
  ROTATION_REQUIRED("rotation_required"),
}

enum class CredentialRevokeErrorCode {
  REQUEST_FAILED,
  MALFORMED_RESPONSE,
}

class CredentialRevokeException(
  val code: CredentialRevokeErrorCode,
) : IllegalStateException(code.name)

data class CredentialRevokeHttpRequest(
  val method: String,
  val path: String,
  val body: String,
)

data class CredentialRevokeCommand(
  val walletId: String,
  val credentialId: String,
  val expectedWalletVersion: Int,
  val reason: CredentialRevokeReason,
)

data class CredentialRevokeResponse(
  val revoked: Boolean,
  val credentialId: String,
  val rotationRecommended: Boolean,
  val revocationLimitation: String,
)

object CredentialRevokeClient {
  fun buildRequest(command: CredentialRevokeCommand): CredentialRevokeHttpRequest =
    CredentialRevokeHttpRequest(
      method = "POST",
      path = "/v1/wallets/${command.walletId}/credentials/${command.credentialId}/revoke",
      body =
        JSONObject()
          .put("reason", command.reason.wireValue)
          .put("expectedWalletVersion", command.expectedWalletVersion)
          .toString(),
    )

  fun parseResponse(
    expectedCredentialId: String,
    statusCode: Int,
    body: String,
  ): CredentialRevokeResponse {
    if (statusCode !in 200..299) throw CredentialRevokeException(CredentialRevokeErrorCode.REQUEST_FAILED)
    val json =
      try {
        JSONObject(body)
      } catch (_: JSONException) {
        throw CredentialRevokeException(CredentialRevokeErrorCode.MALFORMED_RESPONSE)
      }
    val revoked = json.opt("revoked") as? Boolean ?: malformed()
    val credentialId = json.opt("credentialId") as? String ?: malformed()
    val rotationRecommended = json.opt("rotationRecommended") as? Boolean ?: malformed()
    val revocationLimitation = json.opt("revocationLimitation") as? String ?: malformed()
    if (!revoked || credentialId != expectedCredentialId || credentialId.isEmpty()) malformed()
    if (revocationLimitation != LIMITATION) malformed()
    return CredentialRevokeResponse(
      revoked = true,
      credentialId = credentialId,
      rotationRecommended = rotationRecommended,
      revocationLimitation = revocationLimitation,
    )
  }

  private fun malformed(): Nothing =
    throw CredentialRevokeException(CredentialRevokeErrorCode.MALFORMED_RESPONSE)
}
