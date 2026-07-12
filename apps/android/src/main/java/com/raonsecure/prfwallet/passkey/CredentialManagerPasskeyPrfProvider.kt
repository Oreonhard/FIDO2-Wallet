package com.raonsecure.prfwallet.passkey

import android.content.Context
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import org.json.JSONObject

interface CredentialManagerGateway {
  suspend fun getPublicKeyCredential(requestJson: String): String

  suspend fun createPublicKeyCredential(requestJson: String): String
}

class AndroidXCredentialManagerGateway(
  private val context: Context,
  private val credentialManager: CredentialManager = CredentialManager.create(context),
) : CredentialManagerGateway {
  override suspend fun getPublicKeyCredential(requestJson: String): String {
    val request = GetCredentialRequest(listOf(GetPublicKeyCredentialOption(requestJson)))
    val credential = credentialManager.getCredential(context, request).credential
    return (credential as? PublicKeyCredential)?.authenticationResponseJson
      ?: throw PasskeyPrfProviderException(PasskeyPrfProviderError.UNAVAILABLE)
  }

  override suspend fun createPublicKeyCredential(requestJson: String): String {
    val response = credentialManager.createCredential(context, CreatePublicKeyCredentialRequest(requestJson))
    return (response as? CreatePublicKeyCredentialResponse)?.registrationResponseJson
      ?: throw PasskeyPrfProviderException(PasskeyPrfProviderError.UNAVAILABLE)
  }
}

class CredentialManagerPasskeyPrfProvider(
  private val gateway: CredentialManagerGateway,
  private val capability: PasskeyPrfCapability = PasskeyPrfCapability.REQUIRES_ASSERTION_RESULT,
) : PasskeyPrfProvider {
  override suspend fun prfCapability(rpId: String): PasskeyPrfCapability = capability

  override suspend fun deriveLocalKey(
    request: PasskeyPrfRequest,
    parameters: PrfKeyDerivationParameters,
  ): LocalDerivedKey {
    val requestJson = request.requestJson ?: assertionRequestJson(request)
    CredentialManagerPrfJson.requireValidAssertionRequest(request, requestJson)
    val responseJson = gateway.getPublicKeyCredential(requestJson)
    return CredentialManagerPrfJson.deriveLocalKey(responseJson, request.credentialId, parameters)
  }

  suspend fun createPublicKeyCredential(requestJson: String): String =
    gateway.createPublicKeyCredential(requestJson)

  private fun assertionRequestJson(request: PasskeyPrfRequest): String =
    JSONObject()
      .put("challenge", request.challengeBase64Url.requireRequestValue())
      .put("rpId", request.rpId.requireRequestValue())
      .put("userVerification", request.userVerification.requireRequestValue())
      .apply {
        request.timeoutMilliseconds?.let { put("timeout", it) }
      }
      .put("allowCredentials", listOf(credentialDescriptor(request)))
      .put(
        "extensions",
        JSONObject()
          .put(
            "prf",
            JSONObject()
              .put(
                "evalByCredential",
                JSONObject().put(request.credentialId, JSONObject().put("first", request.inputBase64Url)),
              ),
          ),
      )
      .toString()

  private fun credentialDescriptor(request: PasskeyPrfRequest): JSONObject =
    JSONObject()
      .put("type", "public-key")
      .put("id", request.credentialId)
      .apply {
        if (request.credentialTransports.isNotEmpty()) {
          put("transports", request.credentialTransports)
        }
      }

  private fun String?.requireRequestValue(): String =
    takeUnless(String?::isNullOrEmpty) ?: throw PasskeyPrfProviderException(PasskeyPrfProviderError.INVALID_DERIVATION_PARAMETERS)
}
