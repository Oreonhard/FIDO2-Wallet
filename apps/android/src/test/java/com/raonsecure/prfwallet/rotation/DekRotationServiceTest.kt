package com.raonsecure.prfwallet.rotation

import com.raonsecure.prfwallet.passkey.AndroidWalletLocalCrypto
import com.raonsecure.prfwallet.passkey.FakePasskeyPrfProvider
import com.raonsecure.prfwallet.passkey.InMemorySecureWalletVersionStore
import com.raonsecure.prfwallet.passkey.PersistedCredentialDekWrapping
import com.raonsecure.prfwallet.passkey.PersistedWalletBlob
import com.raonsecure.prfwallet.passkey.WalletCryptoFixture
import com.raonsecure.prfwallet.passkey.WalletLocalCryptoErrorCode
import com.raonsecure.prfwallet.passkey.WalletLocalCryptoException
import com.raonsecure.prfwallet.passkey.WalletUnlockRequest
import com.raonsecure.prfwallet.passkey.createFixtureWallet
import com.raonsecure.prfwallet.passkey.decode
import com.raonsecure.prfwallet.recovery.RecoveryKey
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class DekRotationServiceTest {
  @Test
  fun freshMaterialReencryptsAndBuildsSecretFreePayload() = runTest {
    val fixture = WalletCryptoFixture.load()
    val entropy = DeterministicDekRotationEntropySource(rotationEntropy())
    val service = DekRotationService(FakePasskeyPrfProvider(fixture.prfOutput), entropy)

    val rotated = service.rotate(rotationRequest(fixture))
    val persisted = rotated.toPersistedWalletBlob("cred_active")
    val unlocked = unlock(fixture, persisted, credentialId = "cred_active")
    val payload = rotated.toRotationCompleteRequestJson()

    assertArrayEquals(fixture.walletPlaintext, unlocked)
    assertEquals(4, rotated.walletVersion)
    assertEquals("dek_rotated_01", rotated.dekId)
    assertNotEquals(fixture.expectedEncryptedWalletBlob, rotated.encryptedWalletBlob)
    assertNotEquals(fixture.blobNonce.decodeToString(), decode(rotated.encryptedBlobNonce).decodeToString())
    assertEquals(82, decode(rotated.encryptedWalletBlob).size)
    assertEquals(48, decode(rotated.activeKeyWrappings.single().wrappedDek).size)
    assertEquals("eTUu60xHWkIYBRXq1Z7uEPxYBYq_vzB_lZm6i2_iwj4", rotated.activeRecoveryWrappings.single().kdfSalt)
    assertEquals(
      "wallet-recovery:v1:wallet.example.com:user_vector_01:wallet_vector_01:2",
      rotated.activeRecoveryWrappings.single().kdfInfo,
    )
    assertEquals("EoyWSLtt06YbLJ0J03XGdG0smxiz8w0Kdzt09MhDbjw", rotated.activeRecoveryWrappings.single().wrappedDekAad)
    assertNoForbiddenLocalMaterial(payload, fixture)
    println(
      "TODO15_ROTATE_FRESH_OBSERVABLE Android oldBlobHash=${hash(fixture.expectedEncryptedWalletBlob)} " +
        "newBlobHash=${hash(rotated.encryptedWalletBlob)} newBlobBytes=${decode(rotated.encryptedWalletBlob).size} " +
        "wrapBytes=${decode(rotated.activeKeyWrappings.single().wrappedDek).size}",
    )
  }

  @Test
  fun productionEntropyBuildsFreshSecretFreePayload() = runTest {
    val fixture = WalletCryptoFixture.load()
    val rotated = DekRotationService(FakePasskeyPrfProvider(fixture.prfOutput)).rotate(rotationRequest(fixture))
    val payload = rotated.toRotationCompleteRequestJson()

    assertNotEquals(fixture.expectedEncryptedWalletBlob, rotated.encryptedWalletBlob)
    assertEquals(82, decode(rotated.encryptedWalletBlob).size)
    assertEquals(12, decode(rotated.encryptedBlobNonce).size)
    assertNoForbiddenLocalMaterial(payload, fixture)
    println(
      "TODO15_PROD_ENTROPY_OBSERVABLE Android blobHash=${hash(rotated.encryptedWalletBlob)} " +
        "nonceBytes=${decode(rotated.encryptedBlobNonce).size} forbiddenJson=false",
    )
  }

  @Test
  fun oldWrappingCannotDecryptLatestBlobWithoutPartialPayload() = runTest {
    val fixture = WalletCryptoFixture.load()
    val oldWallet = AndroidWalletLocalCrypto(FakePasskeyPrfProvider(fixture.prfOutput), InMemorySecureWalletVersionStore())
    val oldPersisted = oldWallet.createFixtureWallet(fixture)
    val rotated = DekRotationService(FakePasskeyPrfProvider(fixture.prfOutput), DeterministicDekRotationEntropySource(rotationEntropy()))
      .rotate(rotationRequest(fixture))
    val latestWithOldWrapping = rotated.toPersistedWalletBlob(oldPersisted.keyWrapping)

    val error = captureWalletError {
      unlock(fixture, latestWithOldWrapping, credentialId = fixture.credentialId)
    }

    assertEquals(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED, error.code)
    println("TODO15_OLD_WRAPPING_OBSERVABLE Android latestBlobBytes=${decode(rotated.encryptedWalletBlob).size} error=${error.code}")
  }

  @Test
  fun revokedCredentialIsOmittedFromLocalRotationWrappings() = runTest {
    val fixture = WalletCryptoFixture.load()
    val rotated =
      DekRotationService(FakePasskeyPrfProvider(fixture.prfOutput), DeterministicDekRotationEntropySource(rotationEntropy()))
        .rotate(
          rotationRequest(
            fixture,
            credentials =
              listOf(
                rotationCredential("cred_active", fixture),
                rotationCredential("cred_revoked", fixture),
              ),
            revokedCredentialIds = setOf("cred_revoked"),
          ),
        )

    assertEquals(listOf("cred_active"), rotated.activeKeyWrappings.map { it.credentialId })
    assertFalse(rotated.toRotationCompleteRequestJson().contains("cred_revoked"))
    println("TODO15_REVOKED_OMITTED_OBSERVABLE Android active=${rotated.activeKeyWrappings.map { it.credentialId }}")
  }

  @Test
  fun noActiveCredentialWrappingReturnsTypedErrorWithoutPayload() = runTest {
    val fixture = WalletCryptoFixture.load()
    val error = captureRotationError {
      DekRotationService(FakePasskeyPrfProvider(fixture.prfOutput), DeterministicDekRotationEntropySource(rotationEntropy()))
        .rotate(rotationRequest(fixture, revokedCredentialIds = setOf("cred_active")))
    }

    assertEquals(DekRotationErrorCode.NO_ACTIVE_CREDENTIAL_WRAPPINGS, error.code)
    assertEquals(null, error.partialPayload)
  }

  private fun rotationRequest(
    fixture: WalletCryptoFixture,
    credentials: List<DekRotationCredential> = listOf(rotationCredential("cred_active", fixture)),
    revokedCredentialIds: Set<String> = emptySet(),
  ): DekRotationRequest =
    DekRotationRequest(
      rpId = fixture.rpId,
      userId = fixture.userId,
      walletId = fixture.walletId,
      expectedWalletVersion = fixture.walletVersion,
      walletVersion = 4,
      blobVersion = fixture.blobVersion,
      dekId = "dek_rotated_01",
      walletPlaintext = fixture.walletPlaintext,
      activeCredentials = credentials,
      revokedCredentialIds = revokedCredentialIds,
      activeRecoveryKeys =
        listOf(
          DekRotationRecoveryKey(
            recoveryKeyId = "recovery_active",
            wrappingVersion = 2,
            recoveryKey = RecoveryKey(ByteArray(32) { (it + 1).toByte() }),
          ),
        ),
    )

  private fun rotationCredential(credentialId: String, fixture: WalletCryptoFixture): DekRotationCredential =
    DekRotationCredential(
      credentialId = credentialId,
      wrappingVersion = fixture.wrappingVersion,
      clientRandom = fixture.clientRandom,
      serverRandom = fixture.serverRandom,
    )

  private suspend fun unlock(
    fixture: WalletCryptoFixture,
    persisted: PersistedWalletBlob,
    credentialId: String,
  ): ByteArray =
    AndroidWalletLocalCrypto(FakePasskeyPrfProvider(fixture.prfOutput), InMemorySecureWalletVersionStore())
      .unlockWallet(
        WalletUnlockRequest(
          rpId = fixture.rpId,
          userId = fixture.userId,
          walletId = fixture.walletId,
          credentialId = credentialId,
          wrappingVersion = fixture.wrappingVersion,
          clientRandom = fixture.clientRandom,
          serverRandom = fixture.serverRandom,
          persistedWallet = persisted,
        ),
      )

  private suspend fun captureWalletError(block: suspend () -> Unit): WalletLocalCryptoException =
    try {
      block()
      throw AssertionError("expected WalletLocalCryptoException")
    } catch (error: WalletLocalCryptoException) {
      error
    }

  private suspend fun captureRotationError(block: suspend () -> Unit): DekRotationException =
    try {
      block()
      throw AssertionError("expected DekRotationException")
    } catch (error: DekRotationException) {
      error
    }

  private fun RotatedWalletPayload.toPersistedWalletBlob(credentialId: String): PersistedWalletBlob =
    toPersistedWalletBlob(activeKeyWrappings.single { it.credentialId == credentialId }.toPersisted())

  private fun RotatedWalletPayload.toPersistedWalletBlob(wrapping: PersistedCredentialDekWrapping): PersistedWalletBlob =
    PersistedWalletBlob(
      walletId = walletId,
      walletVersion = walletVersion,
      blobVersion = blobVersion,
      dekId = dekId,
      aeadAlg = aeadAlg,
      encryptedWalletBlobBase64Url = encryptedWalletBlob,
      encryptedBlobNonceBase64Url = encryptedBlobNonce,
      encryptedBlobAadBase64Url = encryptedBlobAad,
      keyWrapping = wrapping,
    )

  private fun RotatedCredentialWrapping.toPersisted(): PersistedCredentialDekWrapping =
    PersistedCredentialDekWrapping(
      credentialId = credentialId,
      prfInputBase64Url = prfInput,
      kdfAlg = kdfAlg,
      kdfInfo = kdfInfo,
      wrappingAlg = wrappingAlg,
      wrappingVersion = wrappingVersion,
      wrappedDekBase64Url = wrappedDek,
      wrappedDekNonceBase64Url = wrappedDekNonce,
      wrappedDekAadBase64Url = wrappedDekAad,
    )

  private fun assertNoForbiddenLocalMaterial(payload: String, fixture: WalletCryptoFixture) {
    val json = JSONObject(payload)
    listOf("rawDEK", "walletDEK", "plaintext", "walletPlaintext").forEach { key ->
      assertFalse(payload.contains(key, ignoreCase = true))
    }
    assertFalse(payload.contains(fixture.walletPlaintextBase64Url))
    assertFalse(payload.contains(ROTATED_DEK_BASE64))
    assertEquals(true, json.has("activeKeyWrappings"))
    assertEquals(true, json.has("activeRecoveryWrappings"))
  }

  private fun rotationEntropy(): List<ByteArray> =
    listOf(
      ROTATED_DEK,
      ByteArray(12) { (it + 21).toByte() },
      ByteArray(12) { (it + 41).toByte() },
      ByteArray(12) { (it + 61).toByte() },
    )

  private fun hash(value: String): String =
    Integer.toHexString(value.hashCode())

  private companion object {
    val ROTATED_DEK = ByteArray(32) { (it + 101).toByte() }
    const val ROTATED_DEK_BASE64 = "ZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5_gIGCg4Q"
  }
}

private class DeterministicDekRotationEntropySource(
  values: List<ByteArray>,
) : DekRotationEntropySource {
  private val values = ArrayDeque(values.map(ByteArray::copyOf))

  override fun nextBytes(size: Int): ByteArray {
    val value = values.removeFirstOrNull() ?: throw DekRotationException(DekRotationErrorCode.INVALID_ENTROPY_LENGTH)
    if (value.size != size) throw DekRotationException(DekRotationErrorCode.INVALID_ENTROPY_LENGTH)
    return value
  }
}
