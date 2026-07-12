import { describe, expect, it } from "vitest"
import {
  CredentialRevokeResponseSchema,
  RotationCompleteRequestSchema,
  RotationOptionsResponseSchema,
} from "../src/index.ts"
import {
  BASE64URL_12_BYTES,
  BASE64URL_32_BYTES,
  BASE64URL_ONE_BYTE,
  KEY_WRAPPING_FIXTURE,
  RECOVERY_WRAPPING_FIXTURE,
  WALLET_CIPHERTEXT_FIXTURE,
} from "./contract-fixture-values.ts"

const REVOCATION_LIMITATION =
  "server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"

describe("Todo15 lifecycle contract", () => {
  it("Given revoke response metadata When parsed Then the historical ciphertext limitation is stable", () => {
    expect(
      CredentialRevokeResponseSchema.parse({
        revoked: true,
        credentialId: "cred_123",
        rotationRecommended: true,
        revocationLimitation: REVOCATION_LIMITATION,
      }),
    ).toEqual({
      revoked: true,
      credentialId: "cred_123",
      rotationRecommended: true,
      revocationLimitation: REVOCATION_LIMITATION,
    })
  })

  it("Given rotation options When parsed Then current ciphertext and active targets are exposed without plaintext fields", () => {
    const options = {
      walletId: "wallet_123",
      currentWalletVersion: 12,
      currentDekId: "dek_123",
      ...WALLET_CIPHERTEXT_FIXTURE,
      activeCredentials: [{ type: "public-key", id: "cred_123" }],
      recoveryWrappings: [RECOVERY_WRAPPING_FIXTURE],
    } as const

    expect(RotationOptionsResponseSchema.parse(options)).toEqual(options)
    expect(JSON.stringify(options)).not.toMatch(/walletDEK|walletPlaintext|prfOutput|seed/iu)
  })

  it("Given rotation complete input When forbidden secret fields are nested Then parsing rejects them", () => {
    const request = {
      expectedWalletVersion: 12,
      walletVersion: 13,
      blobVersion: 5,
      dekId: "dek_rotated",
      aeadAlg: "AES-GCM-256",
      encryptedWalletBlob: BASE64URL_ONE_BYTE,
      encryptedBlobNonce: BASE64URL_12_BYTES,
      encryptedBlobAad: BASE64URL_32_BYTES,
      activeKeyWrappings: [{ ...KEY_WRAPPING_FIXTURE, walletDEK: "raw" }],
      activeRecoveryWrappings: [],
    } as const

    expect(RotationCompleteRequestSchema.safeParse(request).success).toBe(false)
  })
})
