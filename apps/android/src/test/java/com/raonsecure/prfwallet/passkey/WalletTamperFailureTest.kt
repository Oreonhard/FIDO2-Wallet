package com.raonsecure.prfwallet.passkey

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

class WalletTamperFailureTest {
  @Test
  fun encryptedWalletBlobTamperFailsClosed() = runTest {
    val fixture = WalletCryptoFixture.load()
    val wallet = fixtureWallet(fixture)
    val persisted = wallet.createFixtureWallet(fixture)

    val error = captureWalletError {
      wallet.unlockFixtureWallet(fixture, persisted.copy(encryptedWalletBlobBase64Url = tamperBase64Url(persisted.encryptedWalletBlobBase64Url)))
    }

    assertEquals(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED, error.code)
    println("TAMPER_OBSERVABLE Android encryptedBlob=${error.code}")
  }

  @Test
  fun encryptedBlobAadHashTamperFailsClosed() = runTest {
    val fixture = WalletCryptoFixture.load()
    val wallet = fixtureWallet(fixture)
    val persisted = wallet.createFixtureWallet(fixture)

    val error = captureWalletError {
      wallet.unlockFixtureWallet(fixture, persisted.copy(encryptedBlobAadBase64Url = tamperBase64Url(persisted.encryptedBlobAadBase64Url)))
    }

    assertEquals(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED, error.code)
    println("TAMPER_OBSERVABLE Android blobAadHash=${error.code}")
  }

  @Test
  fun wrappedDekCiphertextTamperFailsClosed() = runTest {
    val fixture = WalletCryptoFixture.load()
    val wallet = fixtureWallet(fixture)
    val persisted = wallet.createFixtureWallet(fixture)

    val error = captureWalletError {
      wallet.unlockFixtureWallet(
        fixture,
        persisted.copy(
          keyWrapping =
            persisted.keyWrapping.copy(
              wrappedDekBase64Url = tamperBase64Url(persisted.keyWrapping.wrappedDekBase64Url),
            ),
        ),
      )
    }

    assertEquals(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED, error.code)
    println("TAMPER_OBSERVABLE Android wrappedDek=${error.code}")
  }

  private fun fixtureWallet(fixture: WalletCryptoFixture): AndroidWalletLocalCrypto =
    AndroidWalletLocalCrypto(
      prfProvider = FakePasskeyPrfProvider(fixture.prfOutput),
      versionStore = InMemorySecureWalletVersionStore(),
      randomSource = DeterministicWalletRandomSource(listOf(fixture.walletDek, fixture.blobNonce, fixture.wrapNonce)),
    )
}

internal suspend fun AndroidWalletLocalCrypto.createFixtureWallet(
  fixture: WalletCryptoFixture,
): PersistedWalletBlob =
  createWallet(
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

internal suspend fun AndroidWalletLocalCrypto.unlockFixtureWallet(
  fixture: WalletCryptoFixture,
  persisted: PersistedWalletBlob,
): ByteArray =
  unlockWallet(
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

internal suspend fun captureWalletError(
  block: suspend () -> Unit,
): WalletLocalCryptoException =
  try {
    block()
    throw AssertionError("expected WalletLocalCryptoException")
  } catch (error: WalletLocalCryptoException) {
    error
  }

private fun tamperBase64Url(value: String): String =
  if (value.first() == 'A') "B${value.drop(1)}" else "A${value.drop(1)}"
