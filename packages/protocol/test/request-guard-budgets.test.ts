import { describe, expect, it } from "vitest"
import {
  assertNoForbiddenServerSecrets,
  ProtocolError,
  WalletInitRequestSchema,
} from "../src/index.ts"

const MAX_DEPTH = 32
const MAX_VISITED_NODES = 4_096
const MAX_OWN_PROPERTIES = 8_192
const MAX_STRING_CODE_UNITS = 4 * 1024 * 1024

function captureProtocolError(action: () => void): ProtocolError {
  try {
    action()
  } catch (error) {
    if (error instanceof ProtocolError) return error
    throw error
  }
  throw new Error("expected ProtocolError")
}

function nestedObject(depth: number): unknown {
  let value: unknown = "leaf"
  for (let index = 0; index < depth; index += 1) value = { child: value }
  return value
}

function nodeArray(totalNodes: number): readonly object[] {
  return Array.from({ length: totalNodes - 1 }, () => ({}))
}

function objectWithProperties(count: number): Readonly<Record<string, null>> {
  return Object.fromEntries(Array.from({ length: count }, (_, index) => [`p${index}`, null]))
}

describe("bounded server request guard", () => {
  it("Given depth limits When scanning plain containers Then depth 32 passes and depth 33 is rejected generically", () => {
    expect(() => assertNoForbiddenServerSecrets(nestedObject(MAX_DEPTH))).not.toThrow()

    const error = captureProtocolError(() =>
      assertNoForbiddenServerSecrets(nestedObject(MAX_DEPTH + 1)),
    )
    expect(error).toMatchObject({
      code: "request_too_complex",
      path: "$",
      message: "request_too_complex at $",
    })
    expect(error.cause).toBeUndefined()
  })

  it("Given node and property limits When each budget is crossed Then exact limits pass and one extra rejects", () => {
    expect(() => assertNoForbiddenServerSecrets(nodeArray(MAX_VISITED_NODES))).not.toThrow()
    expect(
      captureProtocolError(() => assertNoForbiddenServerSecrets(nodeArray(MAX_VISITED_NODES + 1)))
        .code,
    ).toBe("request_too_complex")

    expect(() =>
      assertNoForbiddenServerSecrets(objectWithProperties(MAX_OWN_PROPERTIES)),
    ).not.toThrow()
    expect(
      captureProtocolError(() =>
        assertNoForbiddenServerSecrets(objectWithProperties(MAX_OWN_PROPERTIES + 1)),
      ).code,
    ).toBe("request_too_complex")
  })

  it("Given aggregate string limits When scanning code units Then 4 MiB passes and one extra rejects without raw leakage", () => {
    expect(() => assertNoForbiddenServerSecrets("x".repeat(MAX_STRING_CODE_UNITS))).not.toThrow()

    const marker = "raw-marker-"
    const raw = `${marker}${"x".repeat(MAX_STRING_CODE_UNITS - marker.length + 1)}`
    const error = captureProtocolError(() => assertNoForbiddenServerSecrets(raw))
    expect(error.code).toBe("request_too_complex")
    expect(error.path).toBe("$")
    expect(error.message).not.toContain(marker)
    expect(JSON.stringify(error)).not.toContain(marker)
  })

  it("Given a million-length sparse unknown array When guarded Then it rejects by length before walking elements", () => {
    const oversizedArray = new Array(1_000_000)
    expect(Object.keys(oversizedArray)).toHaveLength(0)

    const error = captureProtocolError(() =>
      assertNoForbiddenServerSecrets({ metadata: oversizedArray }),
    )
    expect(error).toMatchObject({ code: "request_too_complex", path: "$" })
  })

  it("Given hostile values When safeParse guards them Then it returns custom Zod failures and never throws", () => {
    const raw = "raw-value-must-not-leak"
    const proxy = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error(raw)
        },
      },
    )
    const cycle: Record<string, unknown> = {}
    cycle["self"] = cycle
    const values = [
      { purpose: "wallet_create", deviceName: "ok", seed: raw },
      proxy,
      cycle,
      {
        purpose: "wallet_create",
        deviceName: "ok",
        metadata: new Array(1_000_000),
      },
    ] as const

    for (const value of values) {
      expect(() => WalletInitRequestSchema.safeParse(value)).not.toThrow()
      expect(WalletInitRequestSchema.safeParse(value).success).toBe(false)
    }

    const forbidden = WalletInitRequestSchema.safeParse(values[0])
    expect(forbidden.success).toBe(false)
    if (forbidden.success) throw new Error("expected Zod failure")
    expect(forbidden.error.issues.at(0)).toMatchObject({
      code: "custom",
      path: ["seed"],
      message: "forbidden_server_secret at $.seed",
      params: {
        protocolCode: "forbidden_server_secret",
        protocolPath: "$.seed",
      },
    })

    const budget = WalletInitRequestSchema.safeParse(values[3])
    expect(budget.success).toBe(false)
    if (budget.success) throw new Error("expected Zod failure")
    expect(budget.error.issues.at(0)).toMatchObject({
      code: "custom",
      path: [],
      message: "request_too_complex at $",
      params: { protocolCode: "request_too_complex", protocolPath: "$" },
    })
  })
})
