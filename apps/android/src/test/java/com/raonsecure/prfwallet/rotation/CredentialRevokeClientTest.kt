package com.raonsecure.prfwallet.rotation

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class CredentialRevokeClientTest {
  @Test
  fun buildsTypedRevokeRequestAndParsesHistoricalLimitationResponse() {
    val request =
      CredentialRevokeClient.buildRequest(
        CredentialRevokeCommand(
          walletId = "wallet_01",
          credentialId = "cred_lost",
          expectedWalletVersion = 3,
          reason = CredentialRevokeReason.DEVICE_LOST,
        ),
      )

    assertEquals("POST", request.method)
    assertEquals("/v1/wallets/wallet_01/credentials/cred_lost/revoke", request.path)
    assertEquals("""{"reason":"device_lost","expectedWalletVersion":3}""", request.body)
    assertFalse(request.body.contains("walletDEK"))
    assertFalse(request.body.contains("plaintext", ignoreCase = true))

    val response =
      CredentialRevokeClient.parseResponse(
        expectedCredentialId = "cred_lost",
        statusCode = 200,
        body = """{"revoked":true,"credentialId":"cred_lost","rotationRecommended":true,"revocationLimitation":"server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"}""",
      )

    assertEquals(true, response.revoked)
    assertEquals("cred_lost", response.credentialId)
    assertEquals(true, response.rotationRecommended)
    assertEquals(
      "server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients",
      response.revocationLimitation,
    )
    println("TODO15_REVOKE_CLIENT_OBSERVABLE Android path=${request.path} rotate=${response.rotationRecommended}")
  }

  @Test
  fun malformedResponseAndHttpFailureReturnTypedErrors() {
    val malformed =
      assertThrows(CredentialRevokeException::class.java) {
        CredentialRevokeClient.parseResponse(
          expectedCredentialId = "cred_lost",
          statusCode = 200,
          body = """{"revoked":false,"credentialId":"cred_lost","rotationRecommended":true,"revocationLimitation":"server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"}""",
        )
      }
    val failed =
      assertThrows(CredentialRevokeException::class.java) {
        CredentialRevokeClient.parseResponse(
          expectedCredentialId = "cred_lost",
          statusCode = 403,
          body = """{"error":{"code":"revoked_unlock_denied"}}""",
        )
      }

    assertEquals(CredentialRevokeErrorCode.MALFORMED_RESPONSE, malformed.code)
    assertEquals(CredentialRevokeErrorCode.REQUEST_FAILED, failed.code)
    println("TODO15_REVOKE_FAILURE_OBSERVABLE Android malformed=${malformed.code} http=${failed.code}")
  }
}
