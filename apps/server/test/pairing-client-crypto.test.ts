import { describe, expect, it } from "vitest"
import {
  canonicalTranscriptHash,
  decryptPairingDek,
  derivePairingSas,
  encryptPairingDek,
  generatePairingKeyPair,
  pairingTransferAad,
} from "../src/pairing/client-crypto.ts"
import { PairingCryptoError } from "../src/pairing/errors.ts"
import { PairingTransferTranscriptSchema } from "../src/pairing/schema-types.ts"

describe("pairing client crypto", () => {
  it("Given D1 and D2 X25519 keys When the canonical transcript is shared Then SAS matches and transcript mutation fails AEAD", async () => {
    // Given
    const d1 = await generatePairingKeyPair()
    const d2 = await generatePairingKeyPair()
    const attacker = await generatePairingKeyPair()
    const transferTranscript = PairingTransferTranscriptSchema.parse({
      protocol: "wallet-pairing:v1",
      sessionId: "pair_crypto",
      walletId: "wallet_crypto",
      walletVersion: 7,
      d1EphemeralPublicKey: d1.publicKey,
      d2EphemeralPublicKey: d2.publicKey,
      d1DeviceName: "iPhone 16 Pro",
      d2DeviceName: "iPad Pro",
      newCredentialId: "cred_crypto_new",
    })
    const mutatedTranscript = PairingTransferTranscriptSchema.parse({
      ...transferTranscript,
      d2EphemeralPublicKey: attacker.publicKey,
    })
    const walletDek = Uint8Array.from({ length: 32 }, (_, index) => index + 1)
    const nonce = Uint8Array.from({ length: 12 }, (_, index) => 12 - index)

    // When
    const d1Sas = await derivePairingSas({
      privateKey: d1.privateKey,
      peerPublicKey: d2.publicKey,
      transcriptHash: canonicalTranscriptHash(transferTranscript),
    })
    const d2Sas = await derivePairingSas({
      privateKey: d2.privateKey,
      peerPublicKey: d1.publicKey,
      transcriptHash: canonicalTranscriptHash(transferTranscript),
    })
    const substitutedSas = await derivePairingSas({
      privateKey: d1.privateKey,
      peerPublicKey: attacker.publicKey,
      transcriptHash: canonicalTranscriptHash(mutatedTranscript),
    })
    const encrypted = await encryptPairingDek({
      privateKey: d1.privateKey,
      peerPublicKey: d2.publicKey,
      transferTranscript,
      nonce,
      walletDek,
    })
    const decrypted = await decryptPairingDek({
      privateKey: d2.privateKey,
      peerPublicKey: d1.publicKey,
      transferTranscript,
      encryptedDekPayload: encrypted.encryptedDekPayload,
      nonce: encrypted.encryptedDekPayloadNonce,
    })
    const decryptMutated = decryptPairingDek({
      privateKey: d2.privateKey,
      peerPublicKey: d1.publicKey,
      transferTranscript: mutatedTranscript,
      encryptedDekPayload: encrypted.encryptedDekPayload,
      nonce: encrypted.encryptedDekPayloadNonce,
    })

    // Then
    expect(d1.publicKey).toHaveLength(43)
    expect(d1Sas).toMatch(/^[0-9]{6}$/u)
    expect(d1Sas).toBe(d2Sas)
    expect(substitutedSas).not.toBe(d1Sas)
    expect(decrypted).toEqual(walletDek)
    expect(encrypted.encryptedDekPayloadAad).toBe(pairingTransferAad(transferTranscript))
    await expect(decryptMutated).rejects.toBeInstanceOf(PairingCryptoError)
    await expect(decryptMutated).rejects.toMatchObject({
      code: "pairing_dek_authentication_failed",
    })
  })
})
