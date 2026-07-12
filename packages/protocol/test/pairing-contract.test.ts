import { describe, expect, it } from "vitest"
import * as protocol from "../src/index.ts"
import { PROTOCOL_ENDPOINT_REGISTRY } from "../src/index.ts"
import {
  ASSERTION_WITH_EXTENSIONS,
  BASE64URL_12_BYTES,
  BASE64URL_32_BYTES,
  BASE64URL_ONE_BYTE,
  PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE,
  PAIRING_TRANSFER_TRANSCRIPT_FIXTURE,
} from "./contract-fixtures.ts"

const recentAssertion = {
  challengeId: "challenge_123",
  credentialId: "cred_123",
  assertionResponse: ASSERTION_WITH_EXTENSIONS,
} as const

const keyWrapping = {
  credentialId: "cred_123",
  prfInput: BASE64URL_32_BYTES,
  kdfAlg: "HKDF-SHA256",
  kdfInfo: "wallet-kek:v1:example.com:user_123:wallet_123:cred_123:1",
  wrappingAlg: "AES-GCM-256",
  wrappingVersion: 1,
  wrappedDEK: BASE64URL_ONE_BYTE,
  wrappedDEKNonce: BASE64URL_12_BYTES,
  wrappedDEKAad: BASE64URL_32_BYTES,
} as const

const pairingCases = [
  {
    label: "sessions request",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingSessions.request,
    value: {
      d1DeviceName: "Primary device",
      d1EphemeralPublicKey: BASE64URL_32_BYTES,
      recentAssertion,
    },
  },
  {
    label: "sessions response",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingSessions.response,
    value: {
      sessionId: "pair_123",
      walletId: "wallet_123",
      walletVersion: 12,
      d1EphemeralPublicKey: BASE64URL_32_BYTES,
      pairingQrPayloadHash: BASE64URL_32_BYTES,
      state: "created",
      expiresAt: "2026-07-10T12:00:00.000Z",
    },
  },
  {
    label: "join request",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingJoin.request,
    value: {
      sessionId: "pair_123",
      d2DeviceName: "Second device",
      d2EphemeralPublicKey: BASE64URL_32_BYTES,
    },
  },
  {
    label: "join response",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingJoin.response,
    value: {
      preRegistrationTranscript: PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE,
      preRegistrationTranscriptHash: BASE64URL_32_BYTES,
      state: "joined",
      expiresAt: "2026-07-10T12:00:00.000Z",
    },
  },
  {
    label: "approve request",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingApprove.request,
    value: {
      sessionId: "pair_123",
      preRegistrationTranscriptHash: BASE64URL_32_BYTES,
      sasConfirmed: true,
    },
  },
  {
    label: "approve response",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingApprove.response,
    value: { approved: true, sessionId: "pair_123", state: "approved" },
  },
  {
    label: "dek transfer request",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingDekTransfer.request,
    value: {
      sessionId: "pair_123",
      transferTranscript: PAIRING_TRANSFER_TRANSCRIPT_FIXTURE,
      transferTranscriptHash: BASE64URL_32_BYTES,
      encryptedDekPayload: BASE64URL_ONE_BYTE,
      encryptedDekPayloadNonce: BASE64URL_12_BYTES,
      encryptedDekPayloadAad: BASE64URL_32_BYTES,
      encryptedDekPayloadHash: BASE64URL_32_BYTES,
    },
  },
  {
    label: "dek transfer response",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingDekTransfer.response,
    value: { accepted: true, sessionId: "pair_123", state: "dek_transferred" },
  },
  {
    label: "complete request",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingComplete.request,
    value: { sessionId: "pair_123", transferTranscriptHash: BASE64URL_32_BYTES, keyWrapping },
  },
  {
    label: "complete response",
    schema: PROTOCOL_ENDPOINT_REGISTRY.pairingComplete.response,
    value: {
      completed: true,
      sessionId: "pair_123",
      credentialId: "cred_123",
      wrappingVersion: 1,
    },
  },
] as const

describe("pairing server contract", () => {
  it("Given source-backed pairing metadata When every pairing schema parses Then SAS digits are never on the wire", () => {
    for (const pairingCase of pairingCases) {
      expect(pairingCase.schema.parse(pairingCase.value), pairingCase.label).toEqual(
        pairingCase.value,
      )
      expect(
        pairingCase.schema.safeParse({ ...pairingCase.value, sasCode: "123456" }).success,
        pairingCase.label,
      ).toBe(false)
    }
    expect("SasCodeSchema" in protocol).toBe(false)
  })

  it("Given pairing session creation When recent assertion proof is absent or contains PRF results Then it fails", () => {
    expect(
      PROTOCOL_ENDPOINT_REGISTRY.pairingSessions.request.safeParse({
        d1DeviceName: "Primary device",
        d1EphemeralPublicKey: BASE64URL_32_BYTES,
      }).success,
    ).toBe(false)
    expect(
      PROTOCOL_ENDPOINT_REGISTRY.pairingSessions.request.safeParse({
        d1DeviceName: "Primary device",
        d1EphemeralPublicKey: BASE64URL_32_BYTES,
        recentAssertion: {
          ...recentAssertion,
          assertionResponse: {
            ...ASSERTION_WITH_EXTENSIONS,
            clientExtensionResults: {
              prf: { results: { first: BASE64URL_32_BYTES } },
            },
          },
        },
      }).success,
    ).toBe(false)
  })

  it("Given pairing approval metadata When confirmation is not literal true Then it fails", () => {
    expect(
      PROTOCOL_ENDPOINT_REGISTRY.pairingApprove.request.safeParse({
        sessionId: "pair_123",
        preRegistrationTranscriptHash: BASE64URL_32_BYTES,
        sasConfirmed: false,
      }).success,
    ).toBe(false)
  })
})
