import canonicalize from "canonicalize"
import { z } from "zod"
import { ProtocolError } from "./errors.ts"
import { PROTOCOL_STRING_LIMITS } from "./protocol-limits.ts"

type CanonicalJsonFailureCode = "invalid_json" | "non_canonical_json"
type CanonicalJsonParseResult =
  | { readonly success: true; readonly value: unknown }
  | { readonly success: false; readonly code: CanonicalJsonFailureCode }

function parseBoundedCanonicalJson(value: string): CanonicalJsonParseResult {
  if (value.length > PROTOCOL_STRING_LIMITS.canonicalJson) {
    return { success: false, code: "non_canonical_json" }
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(value)
  } catch {
    return { success: false, code: "invalid_json" }
  }

  try {
    if (canonicalize(parsed) !== value) return { success: false, code: "non_canonical_json" }
  } catch {
    return { success: false, code: "non_canonical_json" }
  }
  return { success: true, value: parsed }
}

export const CanonicalJsonStringSchema = z
  .string()
  .superRefine((value, context) => {
    if (parseBoundedCanonicalJson(value).success) return
    context.addIssue({ code: "custom", message: "invalid canonical JSON" })
  })
  .brand("CanonicalJsonString")
export type CanonicalJsonString = z.infer<typeof CanonicalJsonStringSchema>

function toCanonical(value: unknown): string {
  try {
    const encoded = canonicalize(value)
    if (encoded === undefined) throw new ProtocolError({ code: "non_canonical_json" })
    return encoded
  } catch {
    throw new ProtocolError({ code: "non_canonical_json" })
  }
}

function requireBoundedCanonicalJson(value: string): unknown {
  const result = parseBoundedCanonicalJson(value)
  if (!result.success) throw new ProtocolError({ code: result.code })
  return result.value
}

export function canonicalizeJson(value: unknown): CanonicalJsonString {
  const encoded = toCanonical(value)
  requireBoundedCanonicalJson(encoded)
  return CanonicalJsonStringSchema.parse(encoded)
}

export function assertCanonicalJson(value: string): void {
  requireBoundedCanonicalJson(value)
}

export function parseCanonicalJson(value: string): unknown {
  return requireBoundedCanonicalJson(value)
}
