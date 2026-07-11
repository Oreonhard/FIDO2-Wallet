import { createHash } from "node:crypto"
import { describe, expect, it } from "vitest"
import {
  canonicalizeJson,
  PairingDekTransferAvailableEventSchema,
  PairingJoinedEventSchema,
  PROTOCOL_ENDPOINT_REGISTRY,
  PROTOCOL_SERVER_EVENT_REGISTRY,
  type ProtocolServerEvent,
} from "../src/index.ts"
import {
  BASE64URL_12_BYTES,
  BASE64URL_32_BYTES,
  BASE64URL_ONE_BYTE,
  ISO_EXPIRES_AT,
  PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE,
  PAIRING_TRANSFER_TRANSCRIPT_FIXTURE,
} from "./contract-fixtures.ts"

const joinedEvent = {
  event: "pairing.joined",
  sessionId: "pair_123",
  preRegistrationTranscript: PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE,
  preRegistrationTranscriptHash: BASE64URL_32_BYTES,
  expiresAt: ISO_EXPIRES_AT,
} as const

const transferAvailableEvent = {
  event: "pairing.dek-transfer.available",
  sessionId: "pair_123",
  transferTranscript: PAIRING_TRANSFER_TRANSCRIPT_FIXTURE,
  transferTranscriptHash: BASE64URL_32_BYTES,
  encryptedDekPayload: BASE64URL_ONE_BYTE,
  encryptedDekPayloadNonce: BASE64URL_12_BYTES,
  encryptedDekPayloadAad: BASE64URL_32_BYTES,
  expiresAt: ISO_EXPIRES_AT,
} as const

const forbiddenKeys = [
  "prfOutput",
  "kek",
  "walletDEK",
  "walletPlaintext",
  "seed",
  "recoverySecret",
] as const

function withoutKey(value: Readonly<object>, key: string): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([candidate]) => candidate !== key))
}

function hashCanonical(value: unknown): string {
  return createHash("sha256").update(canonicalizeJson(value)).digest("base64url")
}

describe("pairing relay server events", () => {
  it("Given two valid server events When public schemas parse Then exact transport-agnostic payloads are returned", () => {
    const parsed: readonly ProtocolServerEvent[] = [
      PairingJoinedEventSchema.parse(joinedEvent),
      PairingDekTransferAvailableEventSchema.parse(transferAvailableEvent),
    ]

    expect(parsed).toEqual([joinedEvent, transferAvailableEvent])
  })

  it("Given the public event registry When inspected Then exactly two unique discriminants map to their schemas and endpoints remain 20", () => {
    const contracts = Object.values(PROTOCOL_SERVER_EVENT_REGISTRY)

    expect(contracts).toHaveLength(2)
    expect(new Set(contracts.map((contract) => contract.event)).size).toBe(2)
    expect(contracts.map((contract) => contract.event)).toEqual([
      "pairing.joined",
      "pairing.dek-transfer.available",
    ])
    expect(contracts[0]?.schema.parse(joinedEvent)).toEqual(joinedEvent)
    expect(contracts[1]?.schema.parse(transferAvailableEvent)).toEqual(transferAvailableEvent)
    expect(Object.keys(PROTOCOL_ENDPOINT_REGISTRY)).toHaveLength(20)
  })

  it("Given unknown keys or required omissions When events parse Then strict payloads reject", () => {
    for (const eventCase of [
      { schema: PairingJoinedEventSchema, value: joinedEvent },
      { schema: PairingDekTransferAvailableEventSchema, value: transferAvailableEvent },
    ] as const) {
      expect(eventCase.schema.safeParse({ ...eventCase.value, unknown: true }).success).toBe(false)
      expect(eventCase.schema.safeParse(withoutKey(eventCase.value, "expiresAt")).success).toBe(
        false,
      )
    }
  })

  it("Given hash-only or loose joined events When parsed Then the full pre-registration transcript is required", () => {
    expect(
      PairingJoinedEventSchema.safeParse(withoutKey(joinedEvent, "preRegistrationTranscript"))
        .success,
    ).toBe(false)
    expect(
      PairingJoinedEventSchema.safeParse({
        ...withoutKey(joinedEvent, "preRegistrationTranscript"),
        d1EphemeralPublicKey: BASE64URL_32_BYTES,
        d2EphemeralPublicKey: BASE64URL_32_BYTES,
      }).success,
    ).toBe(false)
  })

  it("Given a hash-only transfer event When parsed Then the full transfer transcript is required", () => {
    expect(
      PairingDekTransferAvailableEventSchema.safeParse(
        withoutKey(transferAvailableEvent, "transferTranscript"),
      ).success,
    ).toBe(false)
  })

  it("Given nested forbidden keys or SAS digits When events parse Then no secret-bearing shape is accepted", () => {
    for (const key of forbiddenKeys) {
      expect(
        PairingJoinedEventSchema.safeParse({
          ...joinedEvent,
          preRegistrationTranscript: {
            ...joinedEvent.preRegistrationTranscript,
            [key]: `raw-${key}`,
          },
        }).success,
      ).toBe(false)
      expect(
        PairingDekTransferAvailableEventSchema.safeParse({
          ...transferAvailableEvent,
          transferTranscript: {
            ...transferAvailableEvent.transferTranscript,
            [key]: `raw-${key}`,
          },
        }).success,
      ).toBe(false)
    }
    for (const value of [
      { ...joinedEvent, sasCode: "123456" },
      { ...transferAvailableEvent, sasCode: "123456" },
    ]) {
      expect(PairingJoinedEventSchema.safeParse(value).success).toBe(false)
      expect(PairingDekTransferAvailableEventSchema.safeParse(value).success).toBe(false)
    }
  })

  it("Given relay crypto fields When lengths exceed contracts Then nonce AAD and ciphertext reject", () => {
    expect(
      PairingDekTransferAvailableEventSchema.safeParse({
        ...transferAvailableEvent,
        encryptedDekPayloadNonce: BASE64URL_ONE_BYTE,
      }).success,
    ).toBe(false)
    expect(
      PairingDekTransferAvailableEventSchema.safeParse({
        ...transferAvailableEvent,
        encryptedDekPayloadAad: BASE64URL_ONE_BYTE,
      }).success,
    ).toBe(false)
    expect(
      PairingDekTransferAvailableEventSchema.safeParse({
        ...transferAvailableEvent,
        encryptedDekPayload: "A".repeat(16_388),
      }).success,
    ).toBe(false)
  })

  it("Given transcript field mutations When clients recompute hashes Then joined and transfer hashes change", () => {
    expect(
      hashCanonical({
        ...joinedEvent.preRegistrationTranscript,
        d2DeviceName: "Changed device",
      }),
    ).not.toBe(hashCanonical(joinedEvent.preRegistrationTranscript))
    expect(
      hashCanonical({
        ...transferAvailableEvent.transferTranscript,
        newCredentialId: "cred_changed",
      }),
    ).not.toBe(hashCanonical(transferAvailableEvent.transferTranscript))
  })
})
