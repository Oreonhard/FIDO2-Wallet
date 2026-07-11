import { describe, expect, it } from "vitest"
import type { z } from "zod"
import {
  PROTOCOL_ENDPOINT_REGISTRY,
  PROTOCOL_ENDPOINTS,
  type ProtocolEndpointId,
} from "../src/index.ts"
import { CONTRACT_FIXTURES } from "./contract-fixtures.ts"

type ContractCase = {
  readonly id: ProtocolEndpointId
  readonly request: z.ZodType
  readonly response: z.ZodType
  readonly requiredRequestKey: string | undefined
  readonly requiredResponseKey: string
}

function withoutKey(
  value: Readonly<Record<string, unknown>>,
  key: string,
): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([candidate]) => candidate !== key))
}

describe("protocol endpoint registry", () => {
  it("Given Phase 01 Todo2 scope When endpoints are inspected Then exactly 20 POST paths are registered", () => {
    const paths = Object.values(PROTOCOL_ENDPOINTS)

    expect(paths).toHaveLength(20)
    expect(new Set(paths).size).toBe(20)
    expect(paths.every((path) => path.startsWith("POST "))).toBe(true)
    expect(paths.every((path) => !path.includes("{"))).toBe(true)
    expect(paths).toContain("POST /v1/wallets/:walletId/pairing/sessions")
    expect(paths).toContain("POST /v1/pairing/:sessionId/dek-transfer")
    expect(paths).toContain("POST /v1/wallets/:walletId/credentials/:credentialId/revoke")
  })

  it("Given every endpoint contract When fixtures parse Then request and response schemas are strict", () => {
    const cases: readonly ContractCase[] = Object.values(PROTOCOL_ENDPOINT_REGISTRY)

    expect(cases).toHaveLength(20)
    for (const testCase of cases) {
      const fixture = CONTRACT_FIXTURES[testCase.id]
      expect(testCase.request.parse(fixture.request), testCase.id).toEqual(fixture.request)
      expect(testCase.response.parse(fixture.response), testCase.id).toEqual(fixture.response)
      expect(
        testCase.request.safeParse({ ...fixture.request, unexpectedContractKey: true }).success,
        testCase.id,
      ).toBe(false)
      expect(
        testCase.response.safeParse({ ...fixture.response, unexpectedContractKey: true }).success,
        testCase.id,
      ).toBe(false)
      if (testCase.requiredRequestKey !== undefined) {
        expect(
          testCase.request.safeParse(withoutKey(fixture.request, testCase.requiredRequestKey))
            .success,
          testCase.id,
        ).toBe(false)
      }
      expect(
        testCase.response.safeParse(withoutKey(fixture.response, testCase.requiredResponseKey))
          .success,
        testCase.id,
      ).toBe(false)
    }
  })
})
