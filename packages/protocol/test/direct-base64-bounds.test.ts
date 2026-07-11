import { describe, expect, it } from "vitest"
import {
  AssertionResponseSchema,
  Base64UrlStringSchema,
  EncryptedWalletBlobSchema,
  KeyWrappingSchema,
  NonEmptyBase64UrlSchema,
  PairingDekTransferRequestSchema,
  PairingEncryptedDekPayloadSchema,
  RecoveryOptionsResponseSchema,
  WebAuthnBinarySchema,
  WrappedKeyMaterialSchema,
} from "../src/index.ts"
import { CONTRACT_FIXTURES } from "./contract-fixtures.ts"

const EXPECTED_BINARY_LIMITS = {
  genericBase64Url: 524_288,
  pairingEncryptedDekPayload: 16_384,
  webauthnBinary: 262_144,
  wrappedKeyMaterial: 2_048,
} as const

const {
  genericBase64Url: GENERIC_BASE64_MAX,
  pairingEncryptedDekPayload: PAIRING_PAYLOAD_MAX,
  webauthnBinary: WEBAUTHN_BINARY_MAX,
  wrappedKeyMaterial: WRAPPED_KEY_MAX,
} = EXPECTED_BINARY_LIMITS

function canonicalBase64Url(length: number): string {
  return "A".repeat(length)
}

describe("direct base64url and encrypted payload bounds", () => {
  it("Given generic public base64url schemas When parsed directly Then 524288 passes and oversized canonical values fail", () => {
    for (const schema of [Base64UrlStringSchema, NonEmptyBase64UrlSchema]) {
      expect(schema.safeParse("AA").success).toBe(true)
      expect(schema.safeParse(canonicalBase64Url(GENERIC_BASE64_MAX)).success).toBe(true)
      expect(schema.safeParse(canonicalBase64Url(GENERIC_BASE64_MAX + 1)).success).toBe(false)
      expect(schema.safeParse(canonicalBase64Url(GENERIC_BASE64_MAX + 4)).success).toBe(false)
      expect(schema.safeParse(canonicalBase64Url(1_000_000)).success).toBe(false)
    }
  })

  it("Given domain base64url schemas When parsed directly Then each field-specific maximum is independent", () => {
    const domains = [
      { schema: WebAuthnBinarySchema, max: WEBAUTHN_BINARY_MAX },
      { schema: EncryptedWalletBlobSchema, max: GENERIC_BASE64_MAX },
      { schema: WrappedKeyMaterialSchema, max: WRAPPED_KEY_MAX },
      { schema: PairingEncryptedDekPayloadSchema, max: PAIRING_PAYLOAD_MAX },
    ] as const

    for (const domain of domains) {
      expect(domain.schema.safeParse("AA").success).toBe(true)
      expect(domain.schema.safeParse(canonicalBase64Url(domain.max)).success).toBe(true)
      expect(domain.schema.safeParse(canonicalBase64Url(domain.max + 1)).success).toBe(false)
      expect(domain.schema.safeParse(canonicalBase64Url(domain.max + 4)).success).toBe(false)
      expect(domain.schema.safeParse(canonicalBase64Url(1_000_000)).success).toBe(false)
    }
  })

  it("Given WebAuthn binary fields When assertion parses directly Then 262144 passes and larger values fail", () => {
    const assertion = CONTRACT_FIXTURES.unlockVerify.request.assertionResponse
    const withClientData = (clientDataJSON: string) => ({
      ...assertion,
      response: { ...assertion.response, clientDataJSON },
    })

    expect(AssertionResponseSchema.safeParse(withClientData("AA")).success).toBe(true)
    expect(
      AssertionResponseSchema.safeParse(withClientData(canonicalBase64Url(WEBAUTHN_BINARY_MAX)))
        .success,
    ).toBe(true)
    expect(
      AssertionResponseSchema.safeParse(withClientData(canonicalBase64Url(WEBAUTHN_BINARY_MAX + 1)))
        .success,
    ).toBe(false)
    expect(
      AssertionResponseSchema.safeParse(withClientData(canonicalBase64Url(WEBAUTHN_BINARY_MAX + 4)))
        .success,
    ).toBe(false)
    expect(
      AssertionResponseSchema.safeParse(withClientData(canonicalBase64Url(1_000_000))).success,
    ).toBe(false)
  })

  it("Given encrypted wallet blobs When response parses directly Then 524288 passes and larger values fail", () => {
    const response = CONTRACT_FIXTURES.recoveryOptions.response
    const withBlob = (encryptedWalletBlob: string) => ({ ...response, encryptedWalletBlob })

    expect(
      RecoveryOptionsResponseSchema.safeParse(withBlob(canonicalBase64Url(GENERIC_BASE64_MAX)))
        .success,
    ).toBe(true)
    expect(
      RecoveryOptionsResponseSchema.safeParse(withBlob(canonicalBase64Url(GENERIC_BASE64_MAX + 1)))
        .success,
    ).toBe(false)
    expect(
      RecoveryOptionsResponseSchema.safeParse(withBlob(canonicalBase64Url(GENERIC_BASE64_MAX + 4)))
        .success,
    ).toBe(false)
    expect(
      RecoveryOptionsResponseSchema.safeParse(withBlob(canonicalBase64Url(1_000_000))).success,
    ).toBe(false)
  })

  it("Given wrapped DEK material When wrapping parses directly Then 2048 passes and larger values fail", () => {
    const wrapping = CONTRACT_FIXTURES.walletComplete.request.keyWrapping
    const withWrappedDek = (wrappedDEK: string) => ({ ...wrapping, wrappedDEK })

    expect(
      KeyWrappingSchema.safeParse(withWrappedDek(canonicalBase64Url(WRAPPED_KEY_MAX))).success,
    ).toBe(true)
    expect(
      KeyWrappingSchema.safeParse(withWrappedDek(canonicalBase64Url(WRAPPED_KEY_MAX + 1))).success,
    ).toBe(false)
    expect(
      KeyWrappingSchema.safeParse(withWrappedDek(canonicalBase64Url(WRAPPED_KEY_MAX + 4))).success,
    ).toBe(false)
    expect(KeyWrappingSchema.safeParse(withWrappedDek(canonicalBase64Url(1_000_000))).success).toBe(
      false,
    )
  })

  it("Given encrypted pairing DEK payloads When request parses Then 16384 passes and field max rejects before aggregate guard", () => {
    const request = CONTRACT_FIXTURES.pairingDekTransfer.request
    const withPayload = (encryptedDekPayload: string) => ({ ...request, encryptedDekPayload })

    expect(
      PairingDekTransferRequestSchema.safeParse(
        withPayload(canonicalBase64Url(PAIRING_PAYLOAD_MAX)),
      ).success,
    ).toBe(true)
    expect(
      PairingDekTransferRequestSchema.safeParse(
        withPayload(canonicalBase64Url(PAIRING_PAYLOAD_MAX + 1)),
      ).success,
    ).toBe(false)
    expect(
      PairingDekTransferRequestSchema.safeParse(
        withPayload(canonicalBase64Url(PAIRING_PAYLOAD_MAX + 4)),
      ).success,
    ).toBe(false)

    const million = PairingDekTransferRequestSchema.safeParse(
      withPayload(canonicalBase64Url(1_000_000)),
    )
    expect(million.success).toBe(false)
    if (million.success) throw new Error("expected Zod failure")
    expect(million.error.issues.some((issue) => issue.path.includes("encryptedDekPayload"))).toBe(
      true,
    )
    expect(
      million.error.issues.some(
        (issue) => issue.code === "custom" && issue.params?.["protocolCode"] !== undefined,
      ),
    ).toBe(false)
  })
})
