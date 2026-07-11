package com.raonsecure.prfwallet.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SecureWalletVersionStoreTest {
  @Test
  fun durableStoreRejectsLowerVersionAfterRestart() {
    val storage = InMemoryWalletVersionRecordStorage()
    val protector = AesGcmVersionRecordProtector(ByteArray(32) { 7 })
    val firstInstance = AuthenticatedWalletVersionStore(storage, protector)
    firstInstance.recordSeenWalletVersion("wallet_restart", 5)

    val restartedInstance = AuthenticatedWalletVersionStore(storage, protector)
    val error =
      assertThrows(WalletLocalCryptoException::class.java) {
        restartedInstance.recordSeenWalletVersion("wallet_restart", 4)
      }

    assertEquals(WalletLocalCryptoErrorCode.ROLLBACK_DETECTED, error.code)
    assertEquals(5, restartedInstance.lastSeenWalletVersion("wallet_restart"))
    println("DURABLE_VERSION_OBSERVABLE Android restartRejected=4 lastSeen=5")
  }

  @Test
  fun durableStoreFailsClosedWhenRecordIsTampered() {
    val storage = InMemoryWalletVersionRecordStorage()
    val protector = AesGcmVersionRecordProtector(ByteArray(32) { 9 })
    AuthenticatedWalletVersionStore(storage, protector).recordSeenWalletVersion("wallet_tamper", 3)
    storage.write("wallet_tamper", "tampered-record")

    val error =
      assertThrows(WalletLocalCryptoException::class.java) {
        AuthenticatedWalletVersionStore(storage, protector).lastSeenWalletVersion("wallet_tamper")
      }

    assertEquals(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED, error.code)
    println("DURABLE_VERSION_OBSERVABLE Android tamper=${error.code}")
  }
}
