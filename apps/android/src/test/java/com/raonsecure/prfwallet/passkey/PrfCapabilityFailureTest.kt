package com.raonsecure.prfwallet.passkey

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

class PrfCapabilityFailureTest {
  @Test
  fun unsupportedPrfProviderFailsExplicitlyBeforeCreate() = runTest {
    val fixture = WalletCryptoFixture.load()
    val wallet =
      AndroidWalletLocalCrypto(
        prfProvider = UnsupportedPrfProvider(),
        versionStore = InMemorySecureWalletVersionStore(),
        randomSource =
          DeterministicWalletRandomSource(
            listOf(fixture.walletDek, fixture.blobNonce, fixture.wrapNonce),
          ),
      )

    val error = captureWalletError {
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
    }

    assertEquals(WalletLocalCryptoErrorCode.PRF_UNSUPPORTED, error.code)
    println("PRF_CAPABILITY_OBSERVABLE Android unsupported=${error.code}")
  }

  @Test
  fun unavailablePrfProviderFailsExplicitlyBeforeUnlock() = runTest {
    val fixture = WalletCryptoFixture.load()
    val createWallet =
      AndroidWalletLocalCrypto(
        prfProvider = FakePasskeyPrfProvider(fixture.prfOutput),
        versionStore = InMemorySecureWalletVersionStore(),
        randomSource =
          DeterministicWalletRandomSource(
            listOf(fixture.walletDek, fixture.blobNonce, fixture.wrapNonce),
          ),
      )
    val persisted =
      createWallet.createWallet(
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
    val unlockWallet =
      AndroidWalletLocalCrypto(
        prfProvider = UnavailablePrfProvider(),
        versionStore = InMemorySecureWalletVersionStore(),
      )

    val error = captureWalletError {
      unlockWallet.unlockWallet(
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
    }

    assertEquals(WalletLocalCryptoErrorCode.PRF_UNAVAILABLE, error.code)
    println("PRF_CAPABILITY_OBSERVABLE Android unavailable=${error.code}")
  }

  private suspend fun captureWalletError(
    block: suspend () -> Unit,
  ): WalletLocalCryptoException =
    try {
      block()
      throw AssertionError("expected WalletLocalCryptoException")
    } catch (error: WalletLocalCryptoException) {
      error
    }
}

private class UnsupportedPrfProvider : PasskeyPrfProvider {
  override suspend fun prfCapability(rpId: String): PasskeyPrfCapability =
    PasskeyPrfCapability.UNSUPPORTED

  override suspend fun deriveLocalKey(
    request: PasskeyPrfRequest,
    parameters: PrfKeyDerivationParameters,
  ): LocalDerivedKey {
    throw AssertionError("deriveLocalKey must not run when PRF is unsupported")
  }
}

private class UnavailablePrfProvider : PasskeyPrfProvider {
  override suspend fun prfCapability(rpId: String): PasskeyPrfCapability =
    PasskeyPrfCapability.SUPPORTED

  override suspend fun deriveLocalKey(
    request: PasskeyPrfRequest,
    parameters: PrfKeyDerivationParameters,
  ): LocalDerivedKey {
    throw PasskeyPrfProviderException(PasskeyPrfProviderError.UNAVAILABLE)
  }
}
