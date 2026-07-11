import { describe, expect, it } from "vitest"
import { AssertionResponseSchema, RegistrationResponseSchema } from "../src/index.ts"
import {
  ASSERTION_WITH_EXTENSIONS,
  BASE64URL_ONE_BYTE,
  REGISTRATION_WITH_EXTENSIONS,
} from "./contract-fixtures.ts"

const safeExtensions = {
  appid: false,
  appidExclude: false,
  credProps: { rk: true },
  hmacCreateSecret: true,
  largeBlob: { supported: true, written: true },
  prf: { enabled: true },
} as const

describe("sanitized WebAuthn extension results", () => {
  it("Given non-secret optional extension metadata When parsed Then registration and assertion allow it", () => {
    expect(
      RegistrationResponseSchema.safeParse({
        ...REGISTRATION_WITH_EXTENSIONS,
        clientExtensionResults: safeExtensions,
      }).success,
    ).toBe(true)
    expect(
      AssertionResponseSchema.safeParse({
        ...ASSERTION_WITH_EXTENSIONS,
        clientExtensionResults: safeExtensions,
      }).success,
    ).toBe(true)
  })

  it("Given raw largeBlob data at either credential boundary When parsed Then strict schemas reject it", () => {
    for (const schema of [RegistrationResponseSchema, AssertionResponseSchema]) {
      const base =
        schema === RegistrationResponseSchema
          ? REGISTRATION_WITH_EXTENSIONS
          : ASSERTION_WITH_EXTENSIONS
      expect(
        schema.safeParse({
          ...base,
          clientExtensionResults: {
            largeBlob: { supported: true, written: true, blob: BASE64URL_ONE_BYTE },
          },
        }).success,
      ).toBe(false)
    }
  })

  it("Given PRF result output When parsed Then the existing strict rejection remains", () => {
    expect(
      AssertionResponseSchema.safeParse({
        ...ASSERTION_WITH_EXTENSIONS,
        clientExtensionResults: {
          prf: { enabled: true, results: { first: BASE64URL_ONE_BYTE } },
        },
      }).success,
    ).toBe(false)
  })
})
