import { createHash } from "node:crypto"
import { describe, expect, it } from "vitest"
import {
  canonicalizeJson,
  encodeBytesToBase64Url,
  PairingApproveRequestSchema,
  PairingDekTransferRequestSchema,
  PairingJoinResponseSchema,
  PairingPreRegistrationTranscriptSchema,
  PairingQrPayloadSchema,
  PairingTransferTranscriptSchema,
  X25519PublicKeySchema,
} from "../src/index.ts"
import {
  BASE64URL_12_BYTES,
  BASE64URL_32_BYTES,
  BASE64URL_ONE_BYTE,
  ISO_EXPIRES_AT,
} from "./contract-fixtures.ts"

const preRegistrationTranscript = {
  protocol: "wallet-pairing:v1",
  sessionId: "pair_123",
  walletId: "wallet_123",
  walletVersion: 12,
  d1EphemeralPublicKey: BASE64URL_32_BYTES,
  d2EphemeralPublicKey: BASE64URL_32_BYTES,
  d1DeviceName: "Primary device",
  d2DeviceName: "Second device",
} as const

const transferTranscript = {
  ...preRegistrationTranscript,
  newCredentialId: "cred_new",
} as const

function hashCanonical(value: unknown): string {
  return createHash("sha256").update(canonicalizeJson(value)).digest("base64url")
}

describe("two-stage pairing transcripts", () => {
  it("Given X25519 public keys When parsed directly Then exact 32-byte values pass and hash-like short values fail", () => {
    expect(X25519PublicKeySchema.safeParse(BASE64URL_32_BYTES).success).toBe(true)
    expect(X25519PublicKeySchema.safeParse(BASE64URL_ONE_BYTE).success).toBe(false)
  })

  it("Given transcript stages When strict schemas parse Then pre-registration excludes and transfer requires the new credential", () => {
    expect(
      PairingPreRegistrationTranscriptSchema.safeParse(preRegistrationTranscript).success,
    ).toBe(true)
    expect(PairingTransferTranscriptSchema.safeParse(transferTranscript).success).toBe(true)
    expect(PairingPreRegistrationTranscriptSchema.safeParse(transferTranscript).success).toBe(false)
    expect(PairingTransferTranscriptSchema.safeParse(preRegistrationTranscript).success).toBe(false)
    expect(
      PairingPreRegistrationTranscriptSchema.safeParse({
        ...preRegistrationTranscript,
        protocol: "wallet-pairing:v2",
      }).success,
    ).toBe(false)
    const { d1DeviceName: _omitted, ...withoutDevice } = preRegistrationTranscript
    expect(PairingPreRegistrationTranscriptSchema.safeParse(withoutDevice).success).toBe(false)
    expect(
      PairingPreRegistrationTranscriptSchema.safeParse({
        ...preRegistrationTranscript,
        d1DeviceName: "Primary\nDevice",
      }).success,
    ).toBe(false)
  })

  it("Given join metadata When the response parses Then reconstructable pre-registration transcript and hash are required", () => {
    const response = {
      preRegistrationTranscript,
      preRegistrationTranscriptHash: BASE64URL_32_BYTES,
      state: "joined",
      expiresAt: ISO_EXPIRES_AT,
    }
    expect(PairingJoinResponseSchema.safeParse(response).success).toBe(true)
    expect(
      PairingJoinResponseSchema.safeParse({
        preRegistrationTranscriptHash: BASE64URL_32_BYTES,
        state: "joined",
        expiresAt: ISO_EXPIRES_AT,
      }).success,
    ).toBe(false)
  })

  it("Given approval and transfer phases When parsed Then each phase uses its explicit transcript hash", () => {
    expect(
      PairingApproveRequestSchema.safeParse({
        sessionId: "pair_123",
        preRegistrationTranscriptHash: BASE64URL_32_BYTES,
        sasConfirmed: true,
      }).success,
    ).toBe(true)
    expect(
      PairingApproveRequestSchema.safeParse({
        sessionId: "pair_123",
        transcriptHash: BASE64URL_32_BYTES,
        sasConfirmed: true,
      }).success,
    ).toBe(false)
    expect(
      PairingDekTransferRequestSchema.safeParse({
        sessionId: "pair_123",
        transferTranscript,
        transferTranscriptHash: BASE64URL_32_BYTES,
        encryptedDekPayload: BASE64URL_ONE_BYTE,
        encryptedDekPayloadNonce: BASE64URL_12_BYTES,
        encryptedDekPayloadAad: BASE64URL_32_BYTES,
        encryptedDekPayloadHash: BASE64URL_32_BYTES,
      }).success,
    ).toBe(true)
    expect(
      PairingDekTransferRequestSchema.safeParse({
        sessionId: "pair_123",
        transferTranscriptHash: BASE64URL_32_BYTES,
        encryptedDekPayload: BASE64URL_ONE_BYTE,
        encryptedDekPayloadNonce: BASE64URL_12_BYTES,
        encryptedDekPayloadAad: BASE64URL_32_BYTES,
        encryptedDekPayloadHash: BASE64URL_32_BYTES,
      }).success,
    ).toBe(false)
  })

  it("Given transcript fields When canonicalized Then ordering is deterministic and device key version or credential changes the phase hash", () => {
    const secondKey = encodeBytesToBase64Url(new Uint8Array(32).fill(1))
    const reordered = {
      d2DeviceName: preRegistrationTranscript.d2DeviceName,
      walletVersion: preRegistrationTranscript.walletVersion,
      protocol: preRegistrationTranscript.protocol,
      d1DeviceName: preRegistrationTranscript.d1DeviceName,
      sessionId: preRegistrationTranscript.sessionId,
      d2EphemeralPublicKey: preRegistrationTranscript.d2EphemeralPublicKey,
      walletId: preRegistrationTranscript.walletId,
      d1EphemeralPublicKey: preRegistrationTranscript.d1EphemeralPublicKey,
    }

    const parsed = PairingPreRegistrationTranscriptSchema.parse(preRegistrationTranscript)
    expect(canonicalizeJson(PairingPreRegistrationTranscriptSchema.parse(reordered))).toBe(
      canonicalizeJson(parsed),
    )

    const preHash = hashCanonical(parsed)
    for (const changed of [
      { ...preRegistrationTranscript, d1DeviceName: "Changed device" },
      { ...preRegistrationTranscript, d2EphemeralPublicKey: secondKey },
      { ...preRegistrationTranscript, walletVersion: 13 },
    ]) {
      expect(hashCanonical(PairingPreRegistrationTranscriptSchema.parse(changed))).not.toBe(preHash)
    }

    const transferHash = hashCanonical(PairingTransferTranscriptSchema.parse(transferTranscript))
    expect(
      hashCanonical(
        PairingTransferTranscriptSchema.parse({
          ...transferTranscript,
          newCredentialId: "cred_changed",
        }),
      ),
    ).not.toBe(transferHash)
  })

  it("Given the Todo14 cross-platform vector When canonicalized Then QR and transcript hashes match the native fixtures", () => {
    const qrPayload = PairingQrPayloadSchema.parse({
      protocol: "wallet-pairing-qr:v1",
      sessionId: "pair_vector_14",
      walletId: "wallet_vector_14",
      walletVersion: 4,
      d1EphemeralPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      d1DeviceName: "Desk Phone",
      expiresAt: "2026-07-10T00:05:00.000Z",
    })
    const vectorPreRegistration = PairingPreRegistrationTranscriptSchema.parse({
      protocol: "wallet-pairing:v1",
      sessionId: "pair_vector_14",
      walletId: "wallet_vector_14",
      walletVersion: 4,
      d1EphemeralPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      d2EphemeralPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
      d1DeviceName: "Desk Phone",
      d2DeviceName: "Tablet",
    })
    const vectorTransfer = PairingTransferTranscriptSchema.parse({
      ...vectorPreRegistration,
      newCredentialId: "cred_vector_14",
    })

    expect(hashCanonical(qrPayload)).toBe("1lPcwrYvMPgsY80jB5GIxoBGaejByK3UsCn3JJNmAXg")
    expect(hashCanonical(vectorPreRegistration)).toBe("Ar_u_G2-BnKGkCLkod3kmchubKKN4WXJZ5U3u_j2YR8")
    expect(hashCanonical(vectorTransfer)).toBe("kiZgEQnt8I7b54K-kMHUKExCCUL-OXRNZ-_8rGtAd-g")
  })
})
