import { describe, expect, it } from "vitest"
import {
  assertNoForbiddenServerSecrets,
  PROTOCOL_ENDPOINT_REGISTRY,
  ProtocolError,
  redactForbiddenServerSecrets,
} from "../src/index.ts"
import { CONTRACT_FIXTURES } from "./contract-fixtures.ts"

const forbiddenKeys = [
  "prfOutput",
  "kek",
  "walletDEK",
  "walletPlaintext",
  "seed",
  "recoverySecret",
] as const

function captureProtocolError(action: () => void): ProtocolError {
  try {
    action()
  } catch (error) {
    if (error instanceof ProtocolError) return error
    throw error
  }
  throw new Error("expected ProtocolError")
}

function injectAtPath(
  value: Readonly<object>,
  key: string,
  raw: string,
  placement: "top" | "nested" | "array",
): Record<string, unknown> {
  switch (placement) {
    case "top":
      return { ...value, [key]: raw }
    case "nested":
      return { ...value, metadata: { [key]: raw } }
    case "array":
      return { ...value, metadata: [{ [key]: raw }] }
  }
}

function expectedPath(key: string, placement: "top" | "nested" | "array"): string {
  switch (placement) {
    case "top":
      return `$.${key}`
    case "nested":
      return `$.metadata.${key}`
    case "array":
      return `$.metadata.0.${key}`
  }
}

describe("forbidden-server-secrets", () => {
  it("Given all 20 request schemas When forbidden keys appear at top, nested, or array depth Then safeParse returns protocol-coded Zod failures", () => {
    const placements = ["top", "nested", "array"] as const

    for (const contract of Object.values(PROTOCOL_ENDPOINT_REGISTRY)) {
      const request = CONTRACT_FIXTURES[contract.id].request
      expect(contract.request.parse(request), contract.id).toEqual(request)
      for (const key of forbiddenKeys) {
        for (const placement of placements) {
          const raw = `raw-${key}-${contract.id}`
          const result = contract.request.safeParse(injectAtPath(request, key, raw, placement))
          expect(result.success, contract.id).toBe(false)
          if (result.success) throw new Error("expected Zod failure")
          expect(result.error.issues.at(0), contract.id).toMatchObject({
            code: "custom",
            message: `forbidden_server_secret at ${expectedPath(key, placement)}`,
            params: {
              protocolCode: "forbidden_server_secret",
              protocolPath: expectedPath(key, placement),
            },
          })
          expect(JSON.stringify(result.error.issues), contract.id).not.toContain(raw)
        }
      }
    }
  })

  it("Given nested scanner inputs When values only mention forbidden words Then keys, not substrings, drive rejection", () => {
    const safe = { note: "seed is a safe value when the key is not forbidden" }

    expect(() => assertNoForbiddenServerSecrets(safe)).not.toThrow()
    expect(redactForbiddenServerSecrets(safe)).toEqual(safe)
    expect(() => assertNoForbiddenServerSecrets({ nested: [{ seed: "raw-seed" }] })).toThrow(
      ProtocolError,
    )
  })

  it("Given unsafe containers When scanned or redacted Then accessors and proxy traps do not leak controlled values", () => {
    let getterCalls = 0
    const accessor = Object.defineProperty({}, "safe", {
      enumerable: true,
      get() {
        getterCalls += 1
        return "getter-secret-12fe"
      },
    })
    const proxy = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error("proxy-secret-88a1")
        },
      },
    )

    for (const value of [accessor, proxy, { safe: "ok", [Symbol("hidden")]: "symbol-secret" }]) {
      const error = captureProtocolError(() => assertNoForbiddenServerSecrets(value))
      const redacted = JSON.stringify(redactForbiddenServerSecrets(value))

      expect(error.code).toBe("non_plain_input")
      expect(JSON.stringify(error)).not.toContain("secret")
      expect(redacted).not.toContain("secret")
    }
    expect(getterCalls).toBe(0)
  })

  it("Given redaction When forbidden values are removed Then original input is not mutated", () => {
    const input = { visible: "ok", nested: [{ walletDEK: "do-not-print" }] }
    const redacted = JSON.stringify(redactForbiddenServerSecrets(input))

    expect(redacted).toContain("[REDACTED:forbidden-secret]")
    expect(redacted).not.toContain("do-not-print")
    expect(input.nested[0]).toEqual({ walletDEK: "do-not-print" })
  })
})
