import { Buffer } from "node:buffer"
import { TextDecoder } from "node:util"
import { z } from "zod"
import { ProtocolError } from "./errors.ts"
import { PROTOCOL_STRING_LIMITS } from "./protocol-limits.ts"

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/u
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true })

function isCanonicalBase64Url(value: string): boolean {
  if (!BASE64URL_RE.test(value) || value.includes("=") || value.length % 4 === 1) return false
  try {
    const decoded = decodeBase64UrlToBytesUnchecked(value)
    return encodeBytesToBase64UrlUnchecked(decoded) === value
  } catch (error) {
    if (error instanceof ProtocolError) return false
    throw error
  }
}

function encodeBytesToBase64UrlUnchecked(value: Uint8Array): string {
  return Buffer.from(value).toString("base64url")
}

function decodeBase64UrlToBytesUnchecked(value: string): Uint8Array {
  try {
    return Uint8Array.from(Buffer.from(value, "base64url"))
  } catch (error) {
    if (error instanceof Error) throw new ProtocolError({ code: "invalid_base64url" })
    throw error
  }
}

const CanonicalBase64UrlSchema = z.string().refine(isCanonicalBase64Url, {
  message: "invalid canonical base64url",
})

export const Base64UrlStringSchema = z
  .string()
  .max(PROTOCOL_STRING_LIMITS.genericBase64Url)
  .pipe(CanonicalBase64UrlSchema)
  .brand("Base64UrlString")
export type Base64UrlString = z.infer<typeof Base64UrlStringSchema>

export type Base64UrlByteLengthConstraint =
  | { readonly kind: "exact"; readonly bytes: number }
  | { readonly kind: "min"; readonly bytes: number }

function matchesByteLength(actual: number, constraint: Base64UrlByteLengthConstraint): boolean {
  switch (constraint.kind) {
    case "exact":
      return actual === constraint.bytes
    case "min":
      return actual >= constraint.bytes
  }
}

function byteLengthMessage(constraint: Base64UrlByteLengthConstraint): string {
  switch (constraint.kind) {
    case "exact":
      return `decoded byte length must equal ${constraint.bytes}`
    case "min":
      return `decoded byte length must be at least ${constraint.bytes}`
  }
}

export function base64UrlByteLengthSchema(constraint: Base64UrlByteLengthConstraint) {
  if (!Number.isSafeInteger(constraint.bytes) || constraint.bytes < 1) {
    throw new ProtocolError({ code: "invalid_api_payload" })
  }
  return z
    .string()
    .max(PROTOCOL_STRING_LIMITS.genericBase64Url)
    .pipe(CanonicalBase64UrlSchema)
    .pipe(
      z.string().superRefine((value, context) => {
        if (!matchesByteLength(decodeBase64UrlToBytesUnchecked(value).byteLength, constraint)) {
          context.addIssue({ code: "custom", message: byteLengthMessage(constraint) })
        }
      }),
    )
    .brand("Base64UrlString")
}

export function decodeBase64UrlToBytes(value: Base64UrlString): Uint8Array {
  if (!isCanonicalBase64Url(value)) throw new ProtocolError({ code: "invalid_base64url" })
  return decodeBase64UrlToBytesUnchecked(value)
}

export function encodeBytesToBase64Url(value: Uint8Array): Base64UrlString {
  const encoded = encodeBytesToBase64UrlUnchecked(value)
  return Base64UrlStringSchema.parse(encoded)
}

export function encodeStringToBase64Url(value: string): Base64UrlString {
  return Base64UrlStringSchema.parse(Buffer.from(value, "utf8").toString("base64url"))
}

export function decodeBase64UrlToString(value: Base64UrlString): string {
  try {
    return UTF8_DECODER.decode(decodeBase64UrlToBytes(value))
  } catch (error) {
    if (error instanceof ProtocolError) throw error
    if (error instanceof TypeError) throw new ProtocolError({ code: "invalid_base64url" })
    throw error
  }
}
