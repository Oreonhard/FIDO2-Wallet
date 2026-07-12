package com.raonsecure.prfwallet.passkey

import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

private const val CREATE_CHALLENGE = "Y3JlYXRlLWNoYWxsZW5nZQ"
private const val SELF_TEST_CHALLENGE = "c2VsZi10ZXN0LWNoYWxsZW5nZQ"
private const val UNLOCK_CHALLENGE = "dW5sb2NrLWNoYWxsZW5nZQ"
private const val USER_VERIFICATION_REQUIRED = "required"
private const val SELF_TEST_TIMEOUT_MILLISECONDS = 12_000L
private const val EXPECTED_SELF_TEST_HASH = "wUIyXHkcOgn27zANEiNe1Tucg19wzV9VgT8jhHAU99o"

class AndroidWalletCredentialManagerCompositionTest {
  @Test
  fun concreteCredentialManagerGatewayReceivesServerAssertionContextForSelfTest() = runTest {
    val fixture = WalletCryptoFixture.load()
    val authenticationJson = authenticationJson(fixture)
    val gateway = RecordingCredentialManagerGateway(authenticationJson)
    val wallet =
      AndroidWalletLocalCrypto(
        prfProvider = CredentialManagerPasskeyPrfProvider(gateway),
        versionStore = InMemorySecureWalletVersionStore(),
      )

    val result =
      wallet.runPrfSelfTest(
        PrfSelfTestRequest(
          assertionContext =
            PrfSelfTestAssertionContext(
              rpId = fixture.rpId,
              challengeBase64Url = SELF_TEST_CHALLENGE,
              userVerification = USER_VERIFICATION_REQUIRED,
              credentialId = fixture.credentialId,
              prfInputBase64Url = fixture.expectedPrfInput,
              credentialTransports = listOf("internal"),
              timeoutMilliseconds = SELF_TEST_TIMEOUT_MILLISECONDS,
            ),
          assertionCredentialJson = authenticationJson,
        ),
      )

    assertEquals(fixture.credentialId, result.credentialId)
    assertEquals(EXPECTED_SELF_TEST_HASH, result.localKeySelfTestHashBase64Url)
    assertEquals(32, decode(result.localKeySelfTestHashBase64Url).size)
    assertEquals(1, gateway.getRequests.size)
    assertCredentialManagerRequest(
      requestJson = gateway.getRequests.single(),
      fixture = fixture,
      expectedChallenge = SELF_TEST_CHALLENGE,
      expectedTransports = listOf("internal"),
      expectedTimeoutMilliseconds = SELF_TEST_TIMEOUT_MILLISECONDS,
    )
    val remotePayloads = gateway.getRequests.single() + result.serverVerifyPayload
    assertFalse(remotePayloads.contains(result.localKeySelfTestHashBase64Url))
    val externallyVisible = remotePayloads + result.localKeySelfTestHashBase64Url
    assertFalse(externallyVisible.contains(fixture.prfOutputBase64Url))
    assertFalse(externallyVisible.contains(fixture.walletDekBase64Url))
    assertFalse(externallyVisible.contains(fixture.walletPlaintextBase64Url))
    println(
      "SELF_TEST_COMPOSITION_OBSERVABLE Android gatewayCalls=${gateway.getRequests.size} " +
        "localHashBytes=${decode(result.localKeySelfTestHashBase64Url).size} " +
        "challenge=$SELF_TEST_CHALLENGE uv=$USER_VERIFICATION_REQUIRED timeoutMs=$SELF_TEST_TIMEOUT_MILLISECONDS",
    )
  }

  @Test
  fun concreteCredentialManagerGatewayReceivesServerAssertionContextForCreateAndUnlock() = runTest {
    val fixture = WalletCryptoFixture.load()
    val gateway = RecordingCredentialManagerGateway(authenticationJson(fixture))
    val wallet =
      AndroidWalletLocalCrypto(
        prfProvider = CredentialManagerPasskeyPrfProvider(gateway),
        versionStore = InMemorySecureWalletVersionStore(),
        randomSource = DeterministicWalletRandomSource(listOf(fixture.walletDek, fixture.blobNonce, fixture.wrapNonce)),
      )

    val persisted =
      wallet.createWallet(
        WalletCreateRequest(
          rpId = fixture.rpId,
          userId = fixture.userId,
          walletId = fixture.walletId,
          credentialId = fixture.credentialId,
          wrappingVersion = fixture.wrappingVersion,
          walletVersion = fixture.walletVersion,
          blobVersion = fixture.blobVersion,
          dekId = fixture.dekId,
          clientRandom = fixture.clientRandom,
          serverRandom = fixture.serverRandom,
          walletPlaintext = fixture.walletPlaintext,
          challengeBase64Url = CREATE_CHALLENGE,
          userVerification = USER_VERIFICATION_REQUIRED,
          credentialTransports = listOf("internal", "hybrid"),
        ),
      )
    val unlocked =
      wallet.unlockWallet(
        WalletUnlockRequest(
          rpId = fixture.rpId,
          userId = fixture.userId,
          walletId = fixture.walletId,
          credentialId = fixture.credentialId,
          wrappingVersion = fixture.wrappingVersion,
          clientRandom = fixture.clientRandom,
          serverRandom = fixture.serverRandom,
          persistedWallet = persisted,
          challengeBase64Url = UNLOCK_CHALLENGE,
          userVerification = USER_VERIFICATION_REQUIRED,
          credentialTransports = listOf("internal", "hybrid"),
        ),
      )

    assertArrayEquals(fixture.walletPlaintext, unlocked)
    assertEquals(2, gateway.getRequests.size)
    assertCredentialManagerRequest(gateway.getRequests[0], fixture, CREATE_CHALLENGE)
    assertCredentialManagerRequest(gateway.getRequests[1], fixture, UNLOCK_CHALLENGE)
    assertFalse(gateway.getRequests.joinToString().contains(fixture.prfOutputBase64Url))
    assertFalse(gateway.getRequests.joinToString().contains(fixture.walletDekBase64Url))
    assertFalse(gateway.getRequests.joinToString().contains(fixture.walletPlaintextBase64Url))
    println(
      "CM_COMPOSITION_OBSERVABLE Android gatewayCalls=${gateway.getRequests.size} " +
        "createChallenge=$CREATE_CHALLENGE unlockChallenge=$UNLOCK_CHALLENGE uv=$USER_VERIFICATION_REQUIRED",
    )
  }
}

private class RecordingCredentialManagerGateway(
  private val authenticationJson: String,
) : CredentialManagerGateway {
  val getRequests = mutableListOf<String>()

  override suspend fun getPublicKeyCredential(requestJson: String): String {
    getRequests += requestJson
    return authenticationJson
  }

  override suspend fun createPublicKeyCredential(requestJson: String): String =
    error("not used by this test")
}

private fun assertCredentialManagerRequest(
  requestJson: String,
  fixture: WalletCryptoFixture,
  expectedChallenge: String,
  expectedTransports: List<String> = listOf("internal", "hybrid"),
  expectedTimeoutMilliseconds: Long? = null,
) {
  val root = JSONObject(requestJson)
  val credential = root.getJSONArray("allowCredentials").getJSONObject(0)
  val prfInput =
    root
      .getJSONObject("extensions")
      .getJSONObject("prf")
      .getJSONObject("evalByCredential")
      .getJSONObject(fixture.credentialId)
      .getString("first")

  assertEquals(expectedChallenge, root.getString("challenge"))
  assertEquals(fixture.rpId, root.getString("rpId"))
  assertEquals(USER_VERIFICATION_REQUIRED, root.getString("userVerification"))
  assertEquals("public-key", credential.getString("type"))
  assertEquals(fixture.credentialId, credential.getString("id"))
  assertEquals(expectedTransports, credential.getJSONArray("transports").toStringList())
  assertEquals(fixture.expectedPrfInput, prfInput)
  if (expectedTimeoutMilliseconds != null) {
    assertEquals(expectedTimeoutMilliseconds, root.getLong("timeout"))
  }
}

private fun authenticationJson(fixture: WalletCryptoFixture): String =
  """
  {
    "id":"${fixture.credentialId}",
    "rawId":"${fixture.credentialId}",
    "type":"public-key",
    "clientExtensionResults":{"prf":{"results":{"first":"${fixture.prfOutputBase64Url}"}}},
    "response":{"clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"}
  }
  """.trimIndent()

private fun org.json.JSONArray.toStringList(): List<String> =
  (0 until length()).map { index -> getString(index) }
