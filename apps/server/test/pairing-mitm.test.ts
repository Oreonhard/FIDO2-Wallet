import { describe, expect, it } from "vitest"
import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../../../packages/protocol/src/ids.ts"
import { createPairingHarness } from "./helpers/pairing-harness.ts"

const USER = UserIdSchema.parse("user_pairing_mitm")
const WALLET = WalletIdSchema.parse("wallet_pairing_mitm")
const OLD_CREDENTIAL = CredentialIdSchema.parse("cred_mitm_old")
const NEW_CREDENTIAL = CredentialIdSchema.parse("cred_mitm_new")
const OTHER_CREDENTIAL = CredentialIdSchema.parse("cred_mitm_other")
const DEK = DekIdSchema.parse("dek_mitm")
const D1_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const D2_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
const SUBSTITUTED_D2_KEY = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
const HASH = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"
const NONCE = "BAQEBAQEBAQEBAQE"
const CIPHERTEXT = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUF"

describe("pairing MITM and lifecycle rejection", () => {
  it("Given a joined session When approval uses a different transcript hash Then SAS mismatch is rejected", async () => {
    // Given
    const harness = await startedHarness()
    const joined = await harness.join()

    // When
    const response = await harness.inject({
      method: "POST",
      url: `/v1/pairing/${joined.sessionId}/approve`,
      payload: {
        sessionId: joined.sessionId,
        preRegistrationTranscriptHash: HASH,
        sasConfirmed: true,
      },
    })

    // Then
    expect(response.statusCode).toBe(409)
    expect(response.json()).toEqual({
      error: { code: "pairing_sas_mismatch", message: "Pairing SAS confirmation failed" },
    })
  })

  it("Given an approved session When D2 public key is substituted in the transfer transcript Then relay is rejected", async () => {
    // Given
    const harness = await approvedHarness()
    const tamperedTranscript = {
      ...harness.joined.preRegistrationTranscript,
      d2EphemeralPublicKey: SUBSTITUTED_D2_KEY,
      newCredentialId: NEW_CREDENTIAL,
    }

    // When
    const response = await harness.inject({
      method: "POST",
      url: `/v1/pairing/${harness.joined.sessionId}/dek-transfer`,
      payload: {
        sessionId: harness.joined.sessionId,
        transferTranscript: tamperedTranscript,
        transferTranscriptHash: HASH,
        encryptedDekPayload: CIPHERTEXT,
        encryptedDekPayloadNonce: NONCE,
        encryptedDekPayloadAad: HASH,
        encryptedDekPayloadHash: HASH,
      },
    })

    // Then
    expect(response.statusCode).toBe(409)
    expect(response.json()).toEqual({
      error: { code: "pairing_transcript_mismatch", message: "Pairing transcript is stale" },
    })
  })

  it("Given a transferred session When completion wraps for a different credential Then D2 credential binding is rejected", async () => {
    // Given
    const harness = await transferredHarness()

    // When
    const response = await harness.inject({
      method: "POST",
      url: `/v1/pairing/${harness.joined.sessionId}/complete`,
      payload: {
        sessionId: harness.joined.sessionId,
        transferTranscriptHash: harness.transferHash,
        keyWrapping: {
          credentialId: OTHER_CREDENTIAL,
          prfInput: HASH,
          kdfAlg: "HKDF-SHA256",
          kdfInfo: "wallet-kek:v1:pairing",
          wrappingAlg: "AES-GCM-256",
          wrappingVersion: WrappingVersionSchema.parse(1),
          wrappedDEK: CIPHERTEXT,
          wrappedDEKNonce: NONCE,
          wrappedDEKAad: HASH,
        },
      },
    })

    // Then
    expect(response.statusCode).toBe(409)
    expect(response.json()).toEqual({
      error: { code: "pairing_credential_mismatch", message: "Pairing credential binding failed" },
    })
  })

  it("Given expired and completed sessions When callers retry Then stale lifecycle states are rejected", async () => {
    // Given
    const expired = await startedHarness()
    expired.clock.advanceBy(10 * 60_000)
    const completed = await transferredHarness()
    await completed.complete()

    // When
    const staleJoin = await expired.inject({
      method: "POST",
      url: `/v1/pairing/${expired.sessionId}/join`,
      payload: {
        sessionId: expired.sessionId,
        d2DeviceName: "iPad Pro",
        d2EphemeralPublicKey: D2_KEY,
      },
    })
    const replayTransfer = await completed.transfer()

    // Then
    expect(staleJoin.statusCode).toBe(410)
    expect(staleJoin.json()).toEqual({
      error: { code: "pairing_session_expired", message: "Pairing session expired" },
    })
    expect(replayTransfer.statusCode).toBe(409)
    expect(replayTransfer.json()).toEqual({
      error: { code: "pairing_state_conflict", message: "Pairing state transition is invalid" },
    })
  })
})

async function startedHarness() {
  const harness = await createPairingHarness({
    userId: USER,
    walletId: WALLET,
    oldCredentialId: OLD_CREDENTIAL,
    newCredentialId: NEW_CREDENTIAL,
    dekId: DEK,
    d1PublicKey: D1_KEY,
    d2PublicKey: D2_KEY,
    ciphertext: CIPHERTEXT,
    nonce: NONCE,
    hash: HASH,
  })
  await harness.create()
  return harness
}

async function approvedHarness() {
  const harness = await startedHarness()
  await harness.join()
  await harness.approve()
  return harness
}

async function transferredHarness() {
  const harness = await approvedHarness()
  await harness.transfer()
  return harness
}
