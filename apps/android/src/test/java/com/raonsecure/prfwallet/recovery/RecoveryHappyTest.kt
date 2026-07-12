package com.raonsecure.prfwallet.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class RecoveryHappyTest {
  @Test
  fun generatedRecoveryKeyWrapsDekWithoutPlaintextLeak() {
    val service =
      RecoveryKeyService(
        randomSource =
          SequenceRecoveryRandomSource(
            listOf(ByteArray(32) { 0x11 }, ByteArray(12) { 0x22 }),
          ),
      )
    val key = service.generateRecoveryKey()
    val wrapping =
      service.wrapWalletDek(
        walletDek = ByteArray(32) { 0x33 },
        key = key,
        context = recoveryFixtureContext(),
      )
    val payload = wrapping.toServerPayload()

    assertEquals(32, key.rawBytes.size)
    assertEquals("9B7xKMuzUPGpGgjMlBPVgXVxD-G5QhMP5TxRcUAd574", wrapping.kdfSalt)
    assertEquals(
      "wallet-recovery:v1:wallet.example.test:user_alice:wallet_recovery_fixture:1",
      wrapping.kdfInfo,
    )
    assertEquals("TV3oO8Z9Uo22mhpe_0SziEGzz0tFJX8sqIiqt9M2NmE", wrapping.wrappedDekAad)
    assertFalse(payload.contains("walletPlaintext"))
    assertFalse(payload.contains(key.displayCode))
    println("RECOVERY_HAPPY_OBSERVABLE Android keyBytes=${key.rawBytes.size}")
  }
}
