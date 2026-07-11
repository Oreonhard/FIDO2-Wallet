import { describe, expect, it } from "vitest"
import * as protocol from "../src/index.ts"
import {
  type CredentialId,
  type DekId,
  PROTOCOL_ENDPOINT_REGISTRY,
  RegistrationVerifyRequestSchema,
  RegistrationVerifyResponseSchema,
  RotationCompleteResponseSchema,
  UnlockVerifyRequestSchema,
  type WalletId,
  WalletInitResponseSchema,
  WrappingVersionSchema,
} from "../src/index.ts"
import {
  ASSERTION_WITH_EXTENSIONS,
  BASE64URL_ONE_BYTE,
  CONTRACT_FIXTURES,
  REGISTRATION_WITH_EXTENSIONS,
} from "./contract-fixtures.ts"

function withoutKey(value: Readonly<object>, key: string): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([candidate]) => candidate !== key))
}

describe("valid-api-fixtures", () => {
  it("Given all 20 endpoint fixtures When parsed through the public registry Then exact request and response contracts hold", () => {
    const contracts = Object.values(PROTOCOL_ENDPOINT_REGISTRY)

    expect(contracts).toHaveLength(20)
    for (const contract of contracts) {
      const fixture = CONTRACT_FIXTURES[contract.id]
      expect(contract.request.parse(fixture.request), `${contract.id} request`).toEqual(
        fixture.request,
      )
      expect(contract.response.parse(fixture.response), `${contract.id} response`).toEqual(
        fixture.response,
      )
    }
  })

  it("Given all 20 endpoint fixtures When unknown keys or required omissions are parsed Then strict schemas reject them", () => {
    for (const contract of Object.values(PROTOCOL_ENDPOINT_REGISTRY)) {
      const fixture = CONTRACT_FIXTURES[contract.id]
      expect(
        contract.request.safeParse({ ...fixture.request, unexpectedContractKey: true }).success,
        `${contract.id} request unknown`,
      ).toBe(false)
      expect(
        contract.response.safeParse({ ...fixture.response, unexpectedContractKey: true }).success,
        `${contract.id} response unknown`,
      ).toBe(false)
      if (contract.requiredRequestKey !== undefined) {
        expect(
          contract.request.safeParse(withoutKey(fixture.request, contract.requiredRequestKey))
            .success,
          `${contract.id} request omission`,
        ).toBe(false)
      }
      expect(
        contract.response.safeParse(withoutKey(fixture.response, contract.requiredResponseKey))
          .success,
        `${contract.id} response omission`,
      ).toBe(false)
    }
  })

  it("Given branded contract fields When parsed Then distinct public brands are retained", () => {
    const wallet: WalletId = WalletInitResponseSchema.parse(
      CONTRACT_FIXTURES.walletInit.response,
    ).walletId
    const credential: CredentialId = RegistrationVerifyResponseSchema.parse(
      CONTRACT_FIXTURES.registrationVerify.response,
    ).credentialId
    const dek: DekId = RotationCompleteResponseSchema.parse(
      CONTRACT_FIXTURES.rotationComplete.response,
    ).dekId
    const wrappingVersion = WrappingVersionSchema.parse(1)

    expect({ wallet, credential, dek, wrappingVersion }).toEqual({
      wallet: "wallet_123",
      credential: "cred_123",
      dek: "dek_123",
      wrappingVersion: 1,
    })
  })

  it("Given sanitized optional WebAuthn fields When accepted fields are present Then raw extras remain rejected", () => {
    expect(
      RegistrationVerifyRequestSchema.parse({
        ...CONTRACT_FIXTURES.registrationVerify.request,
        registrationResponse: REGISTRATION_WITH_EXTENSIONS,
      }).registrationResponse,
    ).toEqual(REGISTRATION_WITH_EXTENSIONS)
    expect(
      UnlockVerifyRequestSchema.parse({
        ...CONTRACT_FIXTURES.unlockVerify.request,
        assertionResponse: ASSERTION_WITH_EXTENSIONS,
      }).assertionResponse,
    ).toEqual(ASSERTION_WITH_EXTENSIONS)
    expect(
      RegistrationVerifyRequestSchema.safeParse({
        ...CONTRACT_FIXTURES.registrationVerify.request,
        registrationResponse: {
          ...REGISTRATION_WITH_EXTENSIONS,
          clientExtensionResults: { prf: { results: { first: BASE64URL_ONE_BYTE } } },
        },
      }).success,
    ).toBe(false)
  })

  it("Given client-only fixtures When production exports are inspected Then fixtures are absent", () => {
    expect("CONTRACT_FIXTURES" in protocol).toBe(false)
  })
})
