import { describe, expect, it } from "vitest"
import {
  base64UrlByteLengthSchema,
  encodeBytesToBase64Url,
  PrfSelfTestOptionsResponseSchema,
  PrfSelfTestVerifyRequestSchema,
  RegistrationVerifyRequestSchema,
  UnlockOptionsResponseSchema,
  UnlockVerifyRequestSchema,
  UnlockVerifyResponseSchema,
  WalletCompleteRequestSchema,
  WalletInitResponseSchema,
} from "../src/index.ts"
import {
  assertionResponseFixture,
  BASE64URL_12_BYTES,
  BASE64URL_32_BYTES,
  CLIENT_ONLY_API_FIXTURES,
  keyWrappingFixture,
  registrationResponseFixture,
} from "./api-fixtures.ts"

function encodedBytes(length: number): string {
  return encodeBytesToBase64Url(new Uint8Array(length))
}

describe("crypto field decoded byte lengths", () => {
  it("Given reusable exact and minimum schemas When decoded lengths cross boundaries Then limits are exact", () => {
    const exact32 = base64UrlByteLengthSchema({ kind: "exact", bytes: 32 })
    const minimumOne = base64UrlByteLengthSchema({ kind: "min", bytes: 1 })

    expect(exact32.safeParse(encodedBytes(31)).success).toBe(false)
    expect(exact32.parse(encodedBytes(32))).toBe(BASE64URL_32_BYTES)
    expect(exact32.safeParse(encodedBytes(33)).success).toBe(false)
    expect(minimumOne.safeParse(encodedBytes(0)).success).toBe(false)
    expect(minimumOne.parse(encodedBytes(1))).toBe("AA")
    expect(minimumOne.parse(encodedBytes(64))).toBe(encodedBytes(64))
  })

  it("Given server random and challenges When parsed Then only documented byte constraints apply", () => {
    for (const length of [31, 33]) {
      expect(
        WalletInitResponseSchema.safeParse({
          ...CLIENT_ONLY_API_FIXTURES.walletInitResponse,
          serverRandom: encodedBytes(length),
        }).success,
      ).toBe(false)
    }

    for (const challenge of [encodedBytes(1), encodedBytes(64)]) {
      const registrationOptions = {
        ...CLIENT_ONLY_API_FIXTURES.walletInitResponse.registrationOptions,
        challenge,
      }
      expect(
        WalletInitResponseSchema.parse({
          ...CLIENT_ONLY_API_FIXTURES.walletInitResponse,
          registrationOptions,
        }).registrationOptions.challenge,
      ).toBe(challenge)
      expect(
        PrfSelfTestOptionsResponseSchema.parse({
          ...CLIENT_ONLY_API_FIXTURES.prfSelfTestOptionsResponse,
          challenge,
        }).challenge,
      ).toBe(challenge)
      expect(
        UnlockOptionsResponseSchema.parse({
          ...CLIENT_ONLY_API_FIXTURES.unlockOptionsResponse,
          challenge,
        }).challenge,
      ).toBe(challenge)
    }

    expect(
      WalletInitResponseSchema.safeParse({
        ...CLIENT_ONLY_API_FIXTURES.walletInitResponse,
        serverRandom: "",
      }).success,
    ).toBe(false)
    expect(
      PrfSelfTestOptionsResponseSchema.safeParse({
        ...CLIENT_ONLY_API_FIXTURES.prfSelfTestOptionsResponse,
        challenge: "",
      }).success,
    ).toBe(false)
  })

  it("Given SHA-256 PRF inputs When parsed Then 32 bytes are required in options and wrapping", () => {
    for (const length of [0, 31, 33]) {
      const prfInput = encodedBytes(length)
      expect(
        PrfSelfTestOptionsResponseSchema.safeParse({
          ...CLIENT_ONLY_API_FIXTURES.prfSelfTestOptionsResponse,
          prfInputsByCredential: { cred_123: { first: prfInput } },
        }).success,
      ).toBe(false)
      expect(
        WalletCompleteRequestSchema.safeParse({
          ...CLIENT_ONLY_API_FIXTURES.walletCompleteRequest,
          keyWrapping: { ...keyWrappingFixture, prfInput },
        }).success,
      ).toBe(false)
    }
    expect(
      WalletCompleteRequestSchema.parse(CLIENT_ONLY_API_FIXTURES.walletCompleteRequest).keyWrapping
        .prfInput,
    ).toBe(BASE64URL_32_BYTES)
  })

  it("Given AES-GCM nonces When parsed Then blob and wrapping nonces require exactly 12 bytes", () => {
    for (const length of [0, 11, 13]) {
      const nonce = encodedBytes(length)
      for (const value of [
        { ...CLIENT_ONLY_API_FIXTURES.walletCompleteRequest, encryptedBlobNonce: nonce },
        {
          ...CLIENT_ONLY_API_FIXTURES.walletCompleteRequest,
          keyWrapping: { ...keyWrappingFixture, wrappedDEKNonce: nonce },
        },
      ]) {
        expect(WalletCompleteRequestSchema.safeParse(value).success).toBe(false)
      }
      expect(
        UnlockVerifyResponseSchema.safeParse({
          ...CLIENT_ONLY_API_FIXTURES.unlockVerifyResponse,
          encryptedBlobNonce: nonce,
        }).success,
      ).toBe(false)
    }
    expect(
      WalletCompleteRequestSchema.parse(CLIENT_ONLY_API_FIXTURES.walletCompleteRequest)
        .encryptedBlobNonce,
    ).toBe(BASE64URL_12_BYTES)
  })

  it("Given encrypted payload fields When empty Then every nonempty contract rejects them", () => {
    const emptyPayloads = [
      { ...CLIENT_ONLY_API_FIXTURES.walletCompleteRequest, encryptedWalletBlob: "" },
      { ...CLIENT_ONLY_API_FIXTURES.walletCompleteRequest, encryptedBlobAad: "" },
      {
        ...CLIENT_ONLY_API_FIXTURES.walletCompleteRequest,
        keyWrapping: { ...keyWrappingFixture, wrappedDEK: "" },
      },
      {
        ...CLIENT_ONLY_API_FIXTURES.walletCompleteRequest,
        keyWrapping: { ...keyWrappingFixture, wrappedDEKAad: "" },
      },
    ]
    for (const value of emptyPayloads) {
      expect(WalletCompleteRequestSchema.safeParse(value).success).toBe(false)
    }
  })

  it("Given WebAuthn credential binary fields When empty Then registration and assertions reject them", () => {
    const emptyRegistrationBinaries = [
      { ...registrationResponseFixture, id: "" },
      { ...registrationResponseFixture, rawId: "" },
      {
        ...registrationResponseFixture,
        response: { ...registrationResponseFixture.response, clientDataJSON: "" },
      },
      {
        ...registrationResponseFixture,
        response: { ...registrationResponseFixture.response, attestationObject: "" },
      },
    ]
    for (const registrationResponse of emptyRegistrationBinaries) {
      expect(
        RegistrationVerifyRequestSchema.safeParse({
          ...CLIENT_ONLY_API_FIXTURES.registrationVerifyRequest,
          registrationResponse,
        }).success,
      ).toBe(false)
    }

    const emptyAssertionBinaries = [
      { ...assertionResponseFixture, id: "" },
      { ...assertionResponseFixture, rawId: "" },
      {
        ...assertionResponseFixture,
        response: { ...assertionResponseFixture.response, clientDataJSON: "" },
      },
      {
        ...assertionResponseFixture,
        response: { ...assertionResponseFixture.response, authenticatorData: "" },
      },
      {
        ...assertionResponseFixture,
        response: { ...assertionResponseFixture.response, signature: "" },
      },
      {
        ...assertionResponseFixture,
        response: { ...assertionResponseFixture.response, userHandle: "" },
      },
    ]
    for (const assertionResponse of emptyAssertionBinaries) {
      const payload = { credentialId: "cred_123", assertionResponse }
      expect(PrfSelfTestVerifyRequestSchema.safeParse(payload).success).toBe(false)
      expect(UnlockVerifyRequestSchema.safeParse(payload).success).toBe(false)
    }
  })
})
