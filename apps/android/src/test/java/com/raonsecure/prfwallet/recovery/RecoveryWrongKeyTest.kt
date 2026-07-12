package com.raonsecure.prfwallet.recovery

import org.junit.Assert.assertEquals
import org.junit.Test

class RecoveryWrongKeyTest {
  @Test
  fun wrongRecoveryKeyFailsAeadBeforePlaintextRelease() {
    val service =
      RecoveryKeyService(
        randomSource =
          SequenceRecoveryRandomSource(
            listOf(ByteArray(32) { 0x11 }, ByteArray(12) { 0x22 }),
          ),
      )
    val wrapping =
      service.wrapWalletDek(
        walletDek = ByteArray(32) { 0x33 },
        key = service.generateRecoveryKey(),
        context = recoveryFixtureContext(),
      )

    val error =
      try {
        service.unwrapWalletDek(
          wrapping = wrapping,
          key = RecoveryKey(ByteArray(32) { 0x44 }),
          context = recoveryFixtureContext(),
        )
        null
      } catch (candidate: RecoveryCryptoException) {
        candidate
      }

    assertEquals(RecoveryCryptoErrorCode.AUTHENTICATION_FAILED, error?.code)
  }
}

internal class SequenceRecoveryRandomSource(
  private val values: List<ByteArray>,
) : RecoveryRandomSource {
  private var index = 0

  override fun nextBytes(size: Int): ByteArray {
    val value = values[index]
    index += 1
    require(value.size == size)
    return value
  }
}

internal fun recoveryFixtureContext(): RecoveryWrappingContext =
  RecoveryWrappingContext(
    rpId = "wallet.example.test",
    userId = "user_alice",
    walletId = "wallet_recovery_fixture",
    walletVersion = 1,
    dekId = "dek_recovery",
    recoveryKeyId = "recovery_primary",
    wrappingVersion = 1,
  )
