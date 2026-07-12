package com.raonsecure.prfwallet.passkey

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

class RollbackGuardTest {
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

  private fun tamperBase64Url(value: String): String =
    if (value.first() == 'A') "B${value.drop(1)}" else "A${value.drop(1)}"
}
