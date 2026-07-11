import { describe, expect, it } from "vitest"
import {
  assertCanonicalJson,
  CanonicalJsonStringSchema,
  canonicalizeJson,
  ProtocolError,
  parseCanonicalJson,
} from "../src/index.ts"

const CANONICAL_JSON_MAX = 65_536

function canonicalString(totalLength: number): string {
  return `"${"a".repeat(totalLength - 2)}"`
}

function captureProtocolError(action: () => void): ProtocolError {
  let captured: unknown
  try {
    action()
  } catch (error) {
    captured = error
  }
  if (captured instanceof ProtocolError) return captured
  if (captured instanceof Error) throw captured
  throw new ProtocolError({ code: "invalid_api_payload" })
}

function serializedError(error: ProtocolError): string {
  return JSON.stringify({
    name: error.name,
    code: error.code,
    path: error.path,
    message: error.message,
    cause: error.cause,
  })
}

describe("non-canonical JSON", () => {
  it("Given raw JSON When the exported schema safe-parses Then syntax and RFC8785 equality are enforced without leaks", () => {
    const rawSecret = '{"seed":"raw-schema-secret-62af",}'
    const rejected = ['{"b":1,"a":2}', rawSecret, '{"a":1,"a":2}', '{"a":"\\u0062"}'] as const

    expect(CanonicalJsonStringSchema.safeParse('{"a":2,"b":1}').success).toBe(true)
    for (const value of rejected) {
      expect(() => CanonicalJsonStringSchema.safeParse(value)).not.toThrow()
      const result = CanonicalJsonStringSchema.safeParse(value)
      expect(result.success).toBe(false)
      if (result.success) throw new Error("expected Zod failure")
      expect(result.error.issues).toMatchObject([
        { code: "custom", path: [], message: "invalid canonical JSON" },
      ])
      expect(JSON.stringify(result.error.issues)).not.toContain("raw-schema-secret-62af")
    }
  })

  it("Given canonical strings at the resource boundary When every public entry point is used Then max passes and max+1 or million fails", () => {
    const atMax = canonicalString(CANONICAL_JSON_MAX)
    const overMax = canonicalString(CANONICAL_JSON_MAX + 1)
    const million = canonicalString(1_000_000)

    expect(CanonicalJsonStringSchema.safeParse(atMax).success).toBe(true)
    expect(CanonicalJsonStringSchema.safeParse(overMax).success).toBe(false)
    expect(CanonicalJsonStringSchema.safeParse(million).success).toBe(false)

    expect(parseCanonicalJson(atMax)).toHaveLength(CANONICAL_JSON_MAX - 2)
    expect(() => assertCanonicalJson(atMax)).not.toThrow()
    for (const value of [overMax, million]) {
      expect(captureProtocolError(() => parseCanonicalJson(value)).code).toBe("non_canonical_json")
      expect(captureProtocolError(() => assertCanonicalJson(value)).code).toBe("non_canonical_json")
    }

    expect(canonicalizeJson("a".repeat(CANONICAL_JSON_MAX - 2))).toHaveLength(CANONICAL_JSON_MAX)
    for (const raw of ["a".repeat(CANONICAL_JSON_MAX - 1), "a".repeat(1_000_000 - 2)]) {
      expect(captureProtocolError(() => canonicalizeJson(raw)).code).toBe("non_canonical_json")
    }
  })

  it("Given unordered JSON When asserted canonical Then a stable mismatch code is returned", () => {
    const error = captureProtocolError(() => assertCanonicalJson('{"b":1,"a":2}'))

    expect(error.code).toBe("non_canonical_json")
    expect(error.message).toBe("non_canonical_json")
    expect(error.cause).toBeUndefined()
  })

  it("Given canonicalizable data When encoded Then keys and nested values are RFC8785 ordered", () => {
    expect(canonicalizeJson({ b: 1, a: { d: "x", c: true } })).toBe(
      '{"a":{"c":true,"d":"x"},"b":1}',
    )
  })

  it("Given number string and duplicate-key edges When parsed Then mismatch codes remain stable", () => {
    for (const value of ["-0", '{"a":"\\u0062"}', '{"a":1,"a":2}']) {
      const error = captureProtocolError(() => parseCanonicalJson(value))
      expect(error.code).toBe("non_canonical_json")
    }
    expect(parseCanonicalJson('{"a":"b"}')).toEqual({ a: "b" })
  })

  it("Given invalid JSON with secret-like text When parsed Then native parser details never escape", () => {
    const raw = '{"seed":"raw-parser-secret-4bd2",}'
    const error = captureProtocolError(() => parseCanonicalJson(raw))
    const output = serializedError(error)

    expect(error.code).toBe("invalid_json")
    expect(error.message).toBe("invalid_json")
    expect(error.cause).toBeUndefined()
    expect(output).not.toContain(raw)
    expect(output).not.toContain("raw-parser-secret-4bd2")
    expect(output).not.toContain("position")
  })

  it("Given escaped secret-like noncanonical input When parsed Then neither spelling leaks", () => {
    const raw = '{"note":"\\u0073eed-secret-91af"}'
    const error = captureProtocolError(() => parseCanonicalJson(raw))
    const output = serializedError(error)

    expect(error.code).toBe("non_canonical_json")
    expect(output).not.toContain("\\u0073eed-secret-91af")
    expect(output).not.toContain("seed-secret-91af")
  })

  it("Given canonicalizer internal failures When encoded Then a cause-free generic error is returned", () => {
    const cyclic: { readonly label: string; self?: unknown } = { label: "canonical-secret-72c0" }
    cyclic.self = cyclic
    const error = captureProtocolError(() => canonicalizeJson(cyclic))
    const output = serializedError(error)

    expect(error.code).toBe("non_canonical_json")
    expect(error.cause).toBeUndefined()
    expect(output).not.toContain("canonical-secret-72c0")
    expect(output).not.toContain("circular")
  })
})
