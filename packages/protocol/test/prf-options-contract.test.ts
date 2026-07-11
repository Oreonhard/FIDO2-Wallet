import { describe, expect, it } from "vitest"
import {
  PrfInputsByCredentialSchema,
  PrfSelfTestOptionsResponseSchema,
  UnlockOptionsResponseSchema,
} from "../src/index.ts"
import { BASE64URL_32_BYTES, BASE64URL_ONE_BYTE } from "./contract-fixtures.ts"

function credentialId(index: number): string {
  return `cred_${index}`
}

function allowCredentials(count: number): readonly object[] {
  return Array.from({ length: count }, (_, index) => ({
    type: "public-key",
    id: credentialId(index),
  }))
}

function prfInputs(count: number): Readonly<Record<string, object>> {
  return Object.fromEntries(
    Array.from({ length: count }, (_, index) => [
      credentialId(index),
      { first: BASE64URL_32_BYTES },
    ]),
  )
}

function options(
  allowed: readonly object[],
  inputs: Readonly<Record<string, object>>,
): Readonly<object> {
  return {
    challenge: BASE64URL_ONE_BYTE,
    allowCredentials: allowed,
    userVerification: "required",
    prfInputsByCredential: inputs,
  }
}

const optionSchemas = [PrfSelfTestOptionsResponseSchema, UnlockOptionsResponseSchema] as const

describe("bounded exact PRF option maps", () => {
  it("Given direct map cardinalities When safe-parsed Then 1 and 32 pass while 0 and 33 fail without throws", () => {
    for (const count of [1, 32]) {
      expect(PrfInputsByCredentialSchema.safeParse(prfInputs(count)).success).toBe(true)
    }
    for (const count of [0, 33]) {
      const value = prfInputs(count)
      expect(() => PrfInputsByCredentialSchema.safeParse(value)).not.toThrow()
      expect(PrfInputsByCredentialSchema.safeParse(value).success).toBe(false)
    }
  })

  it("Given option cardinalities When both endpoint responses parse Then 1 and 32 pass while 0 and 33 fail without throws", () => {
    for (const schema of optionSchemas) {
      for (const count of [1, 32]) {
        expect(schema.safeParse(options(allowCredentials(count), prfInputs(count))).success).toBe(
          true,
        )
      }
      for (const count of [0, 33]) {
        const value = options(allowCredentials(count), prfInputs(count))
        expect(() => schema.safeParse(value)).not.toThrow()
        expect(schema.safeParse(value).success).toBe(false)
      }
    }
  })

  it("Given credential-set drift When either options response parses Then missing extra unrelated and duplicate IDs fail", () => {
    const validAllow = allowCredentials(2)
    const validInputs = prfInputs(2)
    const cases = [
      options(validAllow, prfInputs(1)),
      options(allowCredentials(1), validInputs),
      options(allowCredentials(1), { cred_99: { first: BASE64URL_32_BYTES } }),
      options(
        [
          { type: "public-key", id: "cred_0" },
          { type: "public-key", id: "cred_0" },
        ],
        prfInputs(1),
      ),
    ]

    for (const schema of optionSchemas) {
      for (const value of cases) expect(schema.safeParse(value).success).toBe(false)
    }
  })

  it("Given malformed map entries When options parse Then key and strict value contracts reject", () => {
    const invalidInputs = { AA: { first: BASE64URL_32_BYTES } }
    const inputsWithExtra = {
      cred_0: { first: BASE64URL_32_BYTES, second: BASE64URL_32_BYTES },
    }

    expect(PrfInputsByCredentialSchema.safeParse(invalidInputs).success).toBe(false)
    expect(PrfInputsByCredentialSchema.safeParse(inputsWithExtra).success).toBe(false)

    for (const schema of optionSchemas) {
      expect(schema.safeParse(options(allowCredentials(1), invalidInputs)).success).toBe(false)
      expect(schema.safeParse(options(allowCredentials(1), inputsWithExtra)).success).toBe(false)
    }
  })
})
