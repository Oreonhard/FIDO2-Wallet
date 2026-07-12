package com.raonsecure.prfwallet.passkey

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class CreateUnlockFlowTest {
  @Test
  fun fakeProviderCreatesEncryptedPersistenceAndUnlocksPlaintext() = runTest {
    val fixture = WalletCryptoFixture.load()
    val provider = FakePasskeyPrfProvider(fixture.prfOutput)
    val versionStore = InMemorySecureWalletVersionStore()
    val wallet =
      AndroidWalletLocalCrypto(
        prfProvider = provider,
        versionStore = versionStore,
        randomSource =
          DeterministicWalletRandomSource(
            listOf(fixture.walletDek, fixture.blobNonce, fixture.wrapNonce),
          ),
      )

    val selfTest =
      wallet.runPrfSelfTest(
        PrfSelfTestRequest(
          assertionContext =
            PrfSelfTestAssertionContext(
              rpId = fixture.rpId,
              challengeBase64Url = "AA",
              userVerification = "required",
              credentialId = fixture.credentialId,
              prfInputBase64Url = fixture.expectedPrfInput,
            ),
          assertionCredentialJson = assertionCredentialJson(fixture.credentialId),
        ),
      )
    assertEquals(fixture.credentialId, selfTest.credentialId)
    assertFalse(selfTest.serverVerifyPayload.contains("PRF_RESULT_SENTINEL"))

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
        ),
      )

    assertEquals(fixture.expectedEncryptedWalletBlob, persisted.encryptedWalletBlobBase64Url)
    assertEquals(fixture.expectedWrappedDek, persisted.keyWrapping.wrappedDekBase64Url)
    assertEquals(fixture.expectedWalletBlobAadHash, persisted.encryptedBlobAadBase64Url)
    assertEquals(fixture.expectedDekWrappingAadHash, persisted.keyWrapping.wrappedDekAadBase64Url)
    assertEquals(fixture.expectedPrfInput, persisted.keyWrapping.prfInputBase64Url)
    assertEquals(fixture.expectedKdfInfo, persisted.keyWrapping.kdfInfo)
    assertFalse(persisted.toServerCompletePayload().contains(fixture.prfOutputBase64Url))
    assertFalse(persisted.toServerCompletePayload().contains(fixture.walletDekBase64Url))
    assertFalse(persisted.toServerCompletePayload().contains(fixture.walletPlaintextBase64Url))
    assertFalse(persisted.encryptedWalletBlobBase64Url.contains(fixture.walletPlaintextBase64Url))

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
        ),
      )

    assertArrayEquals(fixture.walletPlaintext, unlocked)
    assertEquals(fixture.walletVersion, versionStore.lastSeenWalletVersion(fixture.walletId))
    println(
      "CREATE_UNLOCK_OBSERVABLE Android encryptedBytes=${decode(persisted.encryptedWalletBlobBase64Url).size} " +
        "wrappedDekBytes=${decode(persisted.keyWrapping.wrappedDekBase64Url).size} plaintextBytes=${unlocked.size}",
    )
  }

  @Test
  fun lowerWalletVersionIsRejectedBeforeDecrypting() = runTest {
    val fixture = WalletCryptoFixture.load()
    val wallet =
      AndroidWalletLocalCrypto(
        prfProvider = FakePasskeyPrfProvider(fixture.prfOutput),
        versionStore = InMemorySecureWalletVersionStore().also {
          it.recordSeenWalletVersion(fixture.walletId, fixture.walletVersion)
        },
        randomSource =
          DeterministicWalletRandomSource(
            listOf(fixture.walletDek, fixture.blobNonce, fixture.wrapNonce),
          ),
      )
    val persisted = wallet.createFixtureWallet(fixture)
    val lowerVersion = persisted.copy(walletVersion = fixture.walletVersion - 1)

    val error = captureWalletError {
      wallet.unlockWallet(
        WalletUnlockRequest(
          rpId = fixture.rpId,
          userId = fixture.userId,
          walletId = fixture.walletId,
          credentialId = fixture.credentialId,
          wrappingVersion = fixture.wrappingVersion,
          clientRandom = fixture.clientRandom,
          serverRandom = fixture.serverRandom,
          persistedWallet = lowerVersion,
        ),
      )
    }

    assertEquals(WalletLocalCryptoErrorCode.ROLLBACK_DETECTED, error.code)
    println("ROLLBACK_GUARD_OBSERVABLE Android rejectedVersion=${lowerVersion.walletVersion}")
  }

  @Test
  fun lowerWalletVersionWithTamperedCiphertextIsRejectedBeforeAuthenticationFailure() = runTest {
    val fixture = WalletCryptoFixture.load()
    val wallet =
      AndroidWalletLocalCrypto(
        prfProvider = FakePasskeyPrfProvider(fixture.prfOutput),
        versionStore = InMemorySecureWalletVersionStore(),
        randomSource =
          DeterministicWalletRandomSource(
            listOf(fixture.walletDek, fixture.blobNonce, fixture.wrapNonce),
          ),
      )
    val persisted = wallet.createFixtureWallet(fixture)
    val tamperedLowerVersion =
      persisted.copy(
        walletVersion = fixture.walletVersion - 1,
        encryptedBlobAadBase64Url = tamperBase64Url(persisted.encryptedBlobAadBase64Url),
      )

    val error = captureWalletError {
      wallet.unlockWallet(
        WalletUnlockRequest(
          rpId = fixture.rpId,
          userId = fixture.userId,
          walletId = fixture.walletId,
          credentialId = fixture.credentialId,
          wrappingVersion = fixture.wrappingVersion,
          clientRandom = fixture.clientRandom,
          serverRandom = fixture.serverRandom,
          persistedWallet = tamperedLowerVersion,
        ),
      )
    }

    assertEquals(WalletLocalCryptoErrorCode.ROLLBACK_DETECTED, error.code)
    println("ROLLBACK_GUARD_OBSERVABLE Android rejectedBeforeAuthFailure=${error.code}")
  }

  @Test
  fun wrongCredentialMappingIsRejected() = runTest {
    val fixture = WalletCryptoFixture.load()
    val wallet =
      AndroidWalletLocalCrypto(
        prfProvider = FakePasskeyPrfProvider(fixture.prfOutput),
        versionStore = InMemorySecureWalletVersionStore(),
        randomSource =
          DeterministicWalletRandomSource(
            listOf(fixture.walletDek, fixture.blobNonce, fixture.wrapNonce),
          ),
      )
    val persisted = wallet.createFixtureWallet(fixture)

    val error = captureWalletError {
      wallet.unlockWallet(
        WalletUnlockRequest(
          rpId = fixture.rpId,
          userId = fixture.userId,
          walletId = fixture.walletId,
          credentialId = "cred_wrong_mapping",
          wrappingVersion = fixture.wrappingVersion,
          clientRandom = fixture.clientRandom,
          serverRandom = fixture.serverRandom,
          persistedWallet = persisted,
        ),
      )
    }

    assertEquals(WalletLocalCryptoErrorCode.CREDENTIAL_WRAPPING_NOT_FOUND, error.code)
    println("WRONG_CREDENTIAL_OBSERVABLE Android rejected=cred_wrong_mapping")
  }

  private fun assertionCredentialJson(credentialId: String): String =
    """
    {
      "id":"$credentialId",
      "rawId":"$credentialId",
      "type":"public-key",
      "response":{"clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"},
      "clientExtensionResults":{"prf":{"enabled":true,"results":{"first":"PRF_RESULT_SENTINEL"}}}
    }
    """.trimIndent()

  private fun tamperBase64Url(value: String): String =
    if (value.first() == 'A') "B${value.drop(1)}" else "A${value.drop(1)}"
}
