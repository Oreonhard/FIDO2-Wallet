import { describe, expect, it } from "vitest"
import type { z } from "zod"
import {
  PROTOCOL_ENDPOINT_REGISTRY,
  type ProtocolEndpointId,
  RegistrationVerifyRequestSchema,
  WalletCompleteRequestSchema,
  WalletInitRequestSchema,
  WrappingVersionSchema,
} from "../src/index.ts"
import {
  ASSERTION_WITH_EXTENSIONS,
  BASE64URL_32_BYTES,
  CONTRACT_FIXTURES,
  REGISTRATION_WITH_EXTENSIONS,
} from "./contract-fixtures.ts"

const forbiddenKeys = [
  "prfOutput",
  "kek",
  "walletDEK",
  "walletPlaintext",
  "seed",
  "recoverySecret",
] as const

function requestEntries(): readonly (readonly [ProtocolEndpointId, z.ZodType])[] {
  return Object.values(PROTOCOL_ENDPOINT_REGISTRY).map(
    (contract) => [contract.id, contract.request] as const,
  )
}

describe("protocol contract security baseline", () => {
  it("Given all server requests When forbidden secrets are nested Then the shared guard returns Zod failures", () => {
    for (const [id, schema] of requestEntries()) {
      const request = CONTRACT_FIXTURES[id].request
      for (const key of forbiddenKeys) {
        const result = schema.safeParse({ ...request, metadata: [{ [key]: `raw-${key}` }] })
        expect(result.success, id).toBe(false)
        if (result.success) throw new Error("expected Zod failure")
        expect(result.error.issues.at(0), id).toMatchObject({
          code: "custom",
          path: ["metadata", 0, key],
          message: `forbidden_server_secret at $.metadata.0.${key}`,
          params: {
            protocolCode: "forbidden_server_secret",
            protocolPath: `$.metadata.0.${key}`,
          },
        })
      }
    }
  })

  it("Given hardening bounds When attacker strings are huge or controlled Then parsing rejects them", () => {
    expect(
      WalletInitRequestSchema.safeParse({
        purpose: "wallet_create",
        deviceName: "x".repeat(1_000_000),
      }).success,
    ).toBe(false)
    expect(
      WalletCompleteRequestSchema.safeParse({
        ...CONTRACT_FIXTURES.walletComplete.request,
        keyWrapping: {
          ...CONTRACT_FIXTURES.walletComplete.request.keyWrapping,
          kdfInfo: "x".repeat(1_000_000),
        },
      }).success,
    ).toBe(false)
    expect(
      WalletCompleteRequestSchema.safeParse({
        ...CONTRACT_FIXTURES.walletComplete.request,
        keyWrapping: {
          ...CONTRACT_FIXTURES.walletComplete.request.keyWrapping,
          kdfInfo: "line\nbreak",
        },
      }).success,
    ).toBe(false)
  })

  it("Given AAD hashes When one byte is supplied Then wallet and wrapping hashes reject it", () => {
    expect(
      WalletCompleteRequestSchema.safeParse({
        ...CONTRACT_FIXTURES.walletComplete.request,
        encryptedBlobAad: "AA",
      }).success,
    ).toBe(false)
    expect(
      WalletCompleteRequestSchema.safeParse({
        ...CONTRACT_FIXTURES.walletComplete.request,
        keyWrapping: {
          ...CONTRACT_FIXTURES.walletComplete.request.keyWrapping,
          wrappedDEKAad: "AA",
        },
      }).success,
    ).toBe(false)
  })

  it("Given sanitized WebAuthn payloads When optional safe extensions are present Then PRF results and unknown extras are rejected", () => {
    expect(
      RegistrationVerifyRequestSchema.parse({
        ...CONTRACT_FIXTURES.registrationVerify.request,
        registrationResponse: REGISTRATION_WITH_EXTENSIONS,
      }).registrationResponse,
    ).toEqual(REGISTRATION_WITH_EXTENSIONS)
    expect(
      RegistrationVerifyRequestSchema.safeParse({
        ...CONTRACT_FIXTURES.registrationVerify.request,
        registrationResponse: {
          ...REGISTRATION_WITH_EXTENSIONS,
          clientExtensionResults: { prf: { results: { first: BASE64URL_32_BYTES } } },
        },
      }).success,
    ).toBe(false)
    expect(
      RegistrationVerifyRequestSchema.safeParse({
        ...CONTRACT_FIXTURES.registrationVerify.request,
        registrationResponse: { ...REGISTRATION_WITH_EXTENSIONS, unexpectedRaw: true },
      }).success,
    ).toBe(false)
    expect(
      PROTOCOL_ENDPOINT_REGISTRY.unlockVerify.request.safeParse({
        ...CONTRACT_FIXTURES.unlockVerify.request,
        assertionResponse: ASSERTION_WITH_EXTENSIONS,
      }).success,
    ).toBe(true)
  })

  it("Given wrapping and pairing brands When parsed Then version and pair_ prefix are enforced", () => {
    expect(WrappingVersionSchema.parse(1)).toBe(1)
    expect(WrappingVersionSchema.safeParse(0).success).toBe(false)
    expect(
      PROTOCOL_ENDPOINT_REGISTRY.pairingJoin.request.parse({
        sessionId: "pair_123",
        d2DeviceName: "Second device",
        d2EphemeralPublicKey: BASE64URL_32_BYTES,
      }),
    ).toEqual(CONTRACT_FIXTURES.pairingJoin.request)
    expect(
      PROTOCOL_ENDPOINT_REGISTRY.pairingJoin.request.safeParse({
        ...CONTRACT_FIXTURES.pairingJoin.request,
        sessionId: "pairing_123",
      }).success,
    ).toBe(false)
  })
})
