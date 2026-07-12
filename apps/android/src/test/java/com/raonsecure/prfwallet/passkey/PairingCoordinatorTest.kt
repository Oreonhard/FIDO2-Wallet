package com.raonsecure.prfwallet.passkey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PairingCoordinatorTest {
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
    val qr = PairingQRCodePayload(
      sessionId = "pair_android",
      walletId = "wallet_android",
      walletVersion = 4,
      d1EphemeralPublicKey = d1.publicKeyBase64Url,
      d1DeviceName = "Pixel 9",
      expiresAt = "2026-07-10T00:05:00.000Z",
    )
    val tamperedQr = qr.copy(d1EphemeralPublicKey = attacker.publicKeyBase64Url)

    assertEquals(6, d1Sas.length)
    assertEquals(d1Sas, d2Sas)
    assertNotEquals(d1Sas, attackerSas)
    assertArrayEquals(walletDek, decrypted)
    assertEquals(transcript.hashBase64Url(), encrypted.encryptedDekPayloadAad)
    assertNotEquals(qr.hashBase64Url(), tamperedQr.hashBase64Url())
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
      "PAIRING_ANDROID_OBSERVABLE sas=$d1Sas ciphertextBytes=${walletBase64Decode(encrypted.encryptedDekPayload).size} transcriptHash=${transcript.hashBase64Url()}"
    )
  }

  @Test
  fun serverQrCodeAndTranscriptHashVectorParity() {
    val qr = PairingQRCodePayload(
      sessionId = "pair_vector_14",
      walletId = "wallet_vector_14",
      walletVersion = 4,
      d1EphemeralPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      d1DeviceName = "Desk Phone",
      expiresAt = "2026-07-10T00:05:00.000Z",
    )
    val preRegistration = PairingTranscript(
      sessionId = "pair_vector_14",
      walletId = "wallet_vector_14",
      walletVersion = 4,
      d1EphemeralPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      d2EphemeralPublicKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
      d1DeviceName = "Desk Phone",
      d2DeviceName = "Tablet",
    )
    val transfer = preRegistration.copy(newCredentialId = "cred_vector_14")

    assertEquals("1lPcwrYvMPgsY80jB5GIxoBGaejByK3UsCn3JJNmAXg", qr.hashBase64Url())
    assertEquals("Ar_u_G2-BnKGkCLkod3kmchubKKN4WXJZ5U3u_j2YR8", preRegistration.hashBase64Url())
    assertEquals("kiZgEQnt8I7b54K-kMHUKExCCUL-OXRNZ-_8rGtAd-g", transfer.hashBase64Url())
  }
}
