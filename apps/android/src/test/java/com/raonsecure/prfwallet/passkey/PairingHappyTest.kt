package com.raonsecure.prfwallet.passkey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PairingHappyTest {
  @Test
  fun sasMatchesAndTranscriptMutationFailsDecryption() {
    val d1 = PairingCoordinator.generateKeyPair()
    val d2 = PairingCoordinator.generateKeyPair()
    val attacker = PairingCoordinator.generateKeyPair()
    val transcript = PairingTranscript(
      sessionId = "pair_android",
      walletId = "wallet_android",
      walletVersion = 4,
      d1EphemeralPublicKey = d1.publicKeyBase64Url,
      d2EphemeralPublicKey = d2.publicKeyBase64Url,
      d1DeviceName = "Pixel 9",
      d2DeviceName = "Pixel Tablet",
      newCredentialId = "cred_android_new",
    )
    val mutated = transcript.copy(d2EphemeralPublicKey = attacker.publicKeyBase64Url)
    val walletDek = ByteArray(32) { index -> (index + 1).toByte() }
    val nonce = ByteArray(12) { 7 }

    val d1Sas = PairingCoordinator.deriveSas(d1.privateKey, d2.publicKeyBase64Url, transcript)
    val d2Sas = PairingCoordinator.deriveSas(d2.privateKey, d1.publicKeyBase64Url, transcript)
    val attackerSas =
      PairingCoordinator.deriveSas(d1.privateKey, attacker.publicKeyBase64Url, mutated)
    val encrypted = PairingCoordinator.encryptDek(
      walletDek = walletDek,
      nonce = nonce,
      privateKey = d1.privateKey,
      peerPublicKeyBase64Url = d2.publicKeyBase64Url,
      transcript = transcript,
    )
    val decrypted = PairingCoordinator.decryptDek(
      encryptedDekPayload = encrypted.encryptedDekPayload,
      nonce = encrypted.encryptedDekPayloadNonce,
      privateKey = d2.privateKey,
      peerPublicKeyBase64Url = d1.publicKeyBase64Url,
      transcript = transcript,
    )

    assertEquals(6, d1Sas.length)
    assertEquals(d1Sas, d2Sas)
    assertNotEquals(d1Sas, attackerSas)
    assertArrayEquals(walletDek, decrypted)
    assertEquals(transcript.hashBase64Url(), encrypted.encryptedDekPayloadAad)
    assertThrows(WalletLocalCryptoException::class.java) {
      PairingCoordinator.decryptDek(
        encryptedDekPayload = encrypted.encryptedDekPayload,
        nonce = encrypted.encryptedDekPayloadNonce,
        privateKey = d2.privateKey,
        peerPublicKeyBase64Url = d1.publicKeyBase64Url,
        transcript = mutated,
      )
    }
    println(
      "PAIRING_HAPPY_OBSERVABLE android sas=$d1Sas ciphertextBytes=${walletBase64Decode(encrypted.encryptedDekPayload).size} transcriptHash=${transcript.hashBase64Url()}"
    )
  }
}
