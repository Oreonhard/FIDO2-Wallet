import { describe, expect, it } from "vitest"
import {
  Base64UrlStringSchema,
  decodeBase64UrlToBytes,
  decodeBase64UrlToString,
  encodeBytesToBase64Url,
  encodeStringToBase64Url,
  ProtocolError,
} from "../src/index.ts"

function callPublicDecodeBytes(value: string) {
  return Reflect.apply(decodeBase64UrlToBytes, undefined, [value])
}

function callPublicDecodeString(value: string) {
  return Reflect.apply(decodeBase64UrlToString, undefined, [value])
}

function expectInvalidBase64Url(action: () => unknown, rejectedInput: string): void {
  try {
    action()
  } catch (error) {
    expect(error).toBeInstanceOf(ProtocolError)
    if (!(error instanceof ProtocolError)) throw error
    expect(error.code).toBe("invalid_base64url")
    expect(error.message).toBe("invalid_base64url")
    expect(error.message).not.toContain(rejectedInput)
    expect(error).not.toHaveProperty("cause")
    return
  }

  throw new Error("expected invalid_base64url ProtocolError")
}

describe("malformed base64url", () => {
  it("Given malformed base64url When parsed Then padding standard alphabet whitespace and aliases are rejected", () => {
    const malformed = ["AQ==", "A/Q", "A Q", "AR", "AAA="]

    for (const value of malformed) {
      expect(() => Base64UrlStringSchema.parse(value)).toThrow()
    }
  })

  it("Given bytes When encoded and decoded Then the strict byte API round trips canonically", () => {
    const bytes = new Uint8Array([0, 1, 2, 253, 254, 255])
    const encoded = encodeBytesToBase64Url(bytes)

    expect(encoded).toBe("AAEC_f7_")
    expect(decodeBase64UrlToBytes(Base64UrlStringSchema.parse(encoded))).toEqual(bytes)
  })

  it("Given malformed raw values When public byte decoder is called Then it rejects generic ProtocolError", () => {
    const malformed = ["AA=", "AA==", "+/", "A A", "A\nA", "A", "AR", "AAA="]

    for (const value of malformed) {
      expectInvalidBase64Url(() => callPublicDecodeBytes(value), value)
    }
  })

  it("Given malformed raw values When public string decoder is called Then it rejects generic ProtocolError", () => {
    const malformed = ["AA=", "AA==", "+/", "A A", "A\nA", "A", "AR", "AAA=", "_w"]

    for (const value of malformed) {
      expectInvalidBase64Url(() => callPublicDecodeString(value), value)
    }
  })

  it("Given valid public values When decoded Then empty bytes UTF-8 and random bytes round trip", () => {
    const emptyBytes = new Uint8Array()
    const fixedBytes = new Uint8Array([0, 1, 2, 253, 254, 255])
    const randomBytes = crypto.getRandomValues(new Uint8Array(32))
    const utf8 = "hello 안녕 🔐 café"

    expect(callPublicDecodeBytes(encodeBytesToBase64Url(emptyBytes))).toEqual(emptyBytes)
    expect(callPublicDecodeBytes(encodeBytesToBase64Url(fixedBytes))).toEqual(fixedBytes)
    expect(callPublicDecodeBytes(encodeBytesToBase64Url(randomBytes))).toEqual(randomBytes)
    expect(callPublicDecodeString(encodeStringToBase64Url(""))).toBe("")
    expect(callPublicDecodeString(encodeStringToBase64Url(utf8))).toBe(utf8)
  })
})
