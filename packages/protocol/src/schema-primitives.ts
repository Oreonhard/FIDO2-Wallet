import { z } from "zod"
import { base64UrlByteLengthSchema } from "./base64url.ts"
import { PROTOCOL_STRING_LIMITS } from "./protocol-limits.ts"
import { findServerRequestGuardIssue } from "./server-request-guard.ts"

export const PublicKeyCredentialTypeSchema = z.literal("public-key")
export const UserVerificationSchema = z.literal("required")
export const AeadAlgSchema = z.literal("AES-GCM-256")
export const KdfAlgSchema = z.literal("HKDF-SHA256")
export const PrfCapabilityStatusSchema = z.literal("client_observed_enabled_unverified_by_server")

export const NonEmptyBase64UrlSchema = base64UrlByteLengthSchema({ kind: "min", bytes: 1 })
export const Sha256Base64UrlSchema = base64UrlByteLengthSchema({ kind: "exact", bytes: 32 })
export const AesGcmNonceBase64UrlSchema = base64UrlByteLengthSchema({
  kind: "exact",
  bytes: 12,
})
export const X25519PublicKeySchema = base64UrlByteLengthSchema({ kind: "exact", bytes: 32 })

function boundedNonEmptyBase64Url(maxChars: number) {
  return z.string().max(maxChars).pipe(NonEmptyBase64UrlSchema)
}

export const WebAuthnBinarySchema = boundedNonEmptyBase64Url(PROTOCOL_STRING_LIMITS.webauthnBinary)
export const EncryptedWalletBlobSchema = boundedNonEmptyBase64Url(
  PROTOCOL_STRING_LIMITS.encryptedWalletBlob,
)
export const WrappedKeyMaterialSchema = boundedNonEmptyBase64Url(
  PROTOCOL_STRING_LIMITS.wrappedKeyMaterial,
)
export const PairingEncryptedDekPayloadSchema = boundedNonEmptyBase64Url(
  PROTOCOL_STRING_LIMITS.pairingEncryptedDekPayload,
)

export function strictObject<Shape extends z.ZodRawShape>(shape: Shape) {
  return z.strictObject(shape).readonly()
}

export function readonlyArray<Item extends z.ZodType>(item: Item) {
  return z.array(item).max(32).readonly()
}

export function nonemptyReadonlyArray<Item extends z.ZodType>(item: Item) {
  return z.array(item).min(1).max(32).readonly()
}

export function serverRequest<Shape extends z.ZodRawShape>(shape: Shape) {
  return z
    .unknown()
    .superRefine((value, context) => {
      const issue = findServerRequestGuardIssue(value)
      if (issue === undefined) return
      context.addIssue({
        code: "custom",
        path: [...issue.zodPath],
        message: `${issue.code} at ${issue.path}`,
        params: { protocolCode: issue.code, protocolPath: issue.path },
      })
    })
    .pipe(strictObject(shape))
}

export const EmptyRequestSchema = serverRequest({})

function hasControlCharacter(value: string): boolean {
  for (const character of value) {
    const codePoint = character.codePointAt(0)
    if (codePoint !== undefined && (codePoint <= 31 || codePoint === 127)) return true
  }
  return false
}

function hasJsonUnsafeCharacter(value: string): boolean {
  return hasControlCharacter(value) || value.includes('"') || value.includes("\\")
}

export const BoundedTokenSchema = z
  .string()
  .max(PROTOCOL_STRING_LIMITS.opaqueToken)
  .pipe(
    z
      .string()
      .min(1)
      .refine((value) => !hasControlCharacter(value), {
        message: "control characters are not allowed",
      }),
  )

export const DeviceNameSchema = z
  .string()
  .max(PROTOCOL_STRING_LIMITS.deviceName)
  .pipe(
    z
      .string()
      .trim()
      .min(1)
      .refine((value) => !hasJsonUnsafeCharacter(value), {
        message: "control, quote, and backslash characters are not allowed",
      }),
  )

export const KdfInfoSchema = z
  .string()
  .max(PROTOCOL_STRING_LIMITS.kdfInfo)
  .pipe(
    z
      .string()
      .min(1)
      .refine((value) => !hasControlCharacter(value), {
        message: "control characters are not allowed",
      }),
  )

const RFC3339_WITH_NANOSECONDS =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/u

export const IsoDateTimeSchema = z
  .string()
  .max(PROTOCOL_STRING_LIMITS.isoDateTime)
  .pipe(z.string().regex(RFC3339_WITH_NANOSECONDS).datetime({ offset: true }))

export const UserEmailSchema = z
  .string()
  .max(PROTOCOL_STRING_LIMITS.userName)
  .pipe(z.string().email())
export const UserDisplayNameSchema = z.string().min(1).max(PROTOCOL_STRING_LIMITS.userName)
export const RpIdSchema = z.string().min(1).max(PROTOCOL_STRING_LIMITS.rpId)
export const RpNameSchema = z.string().min(1).max(PROTOCOL_STRING_LIMITS.rpName)
