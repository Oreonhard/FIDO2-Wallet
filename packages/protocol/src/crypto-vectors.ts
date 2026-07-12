import { Buffer } from "node:buffer"
import { createCipheriv, createDecipheriv, createHash, hkdfSync } from "node:crypto"
import type { z } from "zod"
import { type CanonicalJsonString, canonicalizeJson } from "./canonical-json.ts"
import type {
  DekWrappingAadSchema,
  RecoveryWrappingAadSchema,
  WalletBlobAadSchema,
} from "./crypto-schemas.ts"
import type { CredentialId, UserId, WalletId, WrappingVersion } from "./ids.ts"

const AES_256_KEY_BYTES = 32
const AES_GCM_NONCE_BYTES = 12
const AES_GCM_TAG_BYTES = 16
const WRAPPED_DEK_BYTES = AES_256_KEY_BYTES + AES_GCM_TAG_BYTES
const PRF_RANDOM_BYTES = 32
const PRF_OUTPUT_BYTES = 32
const PRF_INPUT_LABEL = "wallet-prf-input:v1"
const HKDF_SALT_LABEL = "wallet-kek-hkdf-salt:v1"
const HKDF_INFO_LABEL = "wallet-kek:v1"

export const WALLET_CRYPTO_ERROR_CODES = [
  "invalid_random_length",
  "invalid_prf_output_length",
  "invalid_key_length",
  "invalid_wallet_dek_length",
  "invalid_wrapped_dek_length",
  "invalid_nonce_length",
  "invalid_ciphertext_length",
  "authentication_failed",
  "wrapping_version_mismatch",
] as const

export type WalletCryptoErrorCode = (typeof WALLET_CRYPTO_ERROR_CODES)[number]

export class WalletCryptoError extends Error {
  readonly name = "WalletCryptoError"
  readonly code: WalletCryptoErrorCode

  constructor(code: WalletCryptoErrorCode) {
    super(code)
    this.code = code
  }
}

export type PrfInputDerivationInput = {
  readonly rpId: string
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly wrappingVersion: WrappingVersion
  readonly clientRandom: Uint8Array
  readonly serverRandom: Uint8Array
}

export type WalletKekDerivationInput = {
  readonly prfOutput: Uint8Array
  readonly rpId: string
  readonly userId: UserId
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly wrappingVersion: WrappingVersion
}

export type WalletKekMaterial = {
  readonly kek: Uint8Array
  readonly salt: Uint8Array
  readonly info: string
  readonly infoHash: Uint8Array
}

export type WalletBlobAad = z.infer<typeof WalletBlobAadSchema>
export type DekWrappingAad = z.infer<typeof DekWrappingAadSchema>
export type RecoveryWrappingAad = z.infer<typeof RecoveryWrappingAadSchema>

export type WalletBlobAadMaterial = {
  readonly kind: "wallet-blob"
  readonly canonical: CanonicalJsonString
  readonly hash: Uint8Array
}

export type DekWrappingAadMaterial = {
  readonly kind: "wallet-dek-wrap"
  readonly canonical: CanonicalJsonString
  readonly hash: Uint8Array
  readonly wrappingVersion: WrappingVersion
}

type AesEncryptionInput<Aad> = {
  readonly key: Uint8Array
  readonly nonce: Uint8Array
  readonly plaintext: Uint8Array
  readonly aad: Aad
}

type AesDecryptionInput<Aad> = {
  readonly key: Uint8Array
  readonly nonce: Uint8Array
  readonly ciphertext: Uint8Array
  readonly aad: Aad
}

export type WalletBlobEncryptionInput = AesEncryptionInput<WalletBlobAadMaterial>
export type WalletBlobDecryptionInput = AesDecryptionInput<WalletBlobAadMaterial>
export type WalletDekWrappingInput = {
  readonly kek: Uint8Array
  readonly nonce: Uint8Array
  readonly walletDek: Uint8Array
  readonly aad: DekWrappingAadMaterial
}
export type WalletDekUnwrappingInput = {
  readonly kek: Uint8Array
  readonly nonce: Uint8Array
  readonly wrappedDek: Uint8Array
  readonly aad: DekWrappingAadMaterial
  readonly expectedWrappingVersion: WrappingVersion
}

function requireLength(value: Uint8Array, expected: number, code: WalletCryptoErrorCode): void {
  if (value.byteLength !== expected) throw new WalletCryptoError(code)
}

function encodeUtf8(parts: readonly string[]): Uint8Array {
  return Uint8Array.from(Buffer.from(parts.join(""), "utf8"))
}

export function sha256(value: Uint8Array): Uint8Array {
  return Uint8Array.from(createHash("sha256").update(value).digest())
}

export function derivePrfInput(input: PrfInputDerivationInput): Uint8Array {
  requireLength(input.clientRandom, PRF_RANDOM_BYTES, "invalid_random_length")
  requireLength(input.serverRandom, PRF_RANDOM_BYTES, "invalid_random_length")
  const context = encodeUtf8([
    PRF_INPUT_LABEL,
    input.rpId,
    input.walletId,
    input.credentialId,
    input.wrappingVersion.toString(10),
  ])
  return sha256(
    Uint8Array.from(
      Buffer.concat([
        Buffer.from(context),
        Buffer.from(input.clientRandom),
        Buffer.from(input.serverRandom),
      ]),
    ),
  )
}

export function deriveWalletKek(input: WalletKekDerivationInput): WalletKekMaterial {
  requireLength(input.prfOutput, PRF_OUTPUT_BYTES, "invalid_prf_output_length")
  const salt = sha256(encodeUtf8([HKDF_SALT_LABEL, input.rpId, input.userId, input.walletId]))
  const info = [
    HKDF_INFO_LABEL,
    input.rpId,
    input.userId,
    input.walletId,
    input.credentialId,
    input.wrappingVersion.toString(10),
  ].join("")
  const encodedInfo = encodeUtf8([info])
  return {
    kek: new Uint8Array(hkdfSync("sha256", input.prfOutput, salt, encodedInfo, AES_256_KEY_BYTES)),
    salt,
    info,
    infoHash: sha256(encodedInfo),
  }
}

export function createWalletBlobAad(value: WalletBlobAad): WalletBlobAadMaterial {
  const canonical = canonicalizeJson(value)
  return {
    kind: "wallet-blob",
    canonical,
    hash: sha256(encodeUtf8([canonical])),
  }
}

export function createDekWrappingAad(value: DekWrappingAad): DekWrappingAadMaterial {
  const canonical = canonicalizeJson(value)
  return {
    kind: "wallet-dek-wrap",
    canonical,
    hash: sha256(encodeUtf8([canonical])),
    wrappingVersion: value.wrapping_version,
  }
}

export function createRecoveryWrappingAad(value: RecoveryWrappingAad): DekWrappingAadMaterial {
  const canonical = canonicalizeJson(value)
  return {
    kind: "wallet-dek-wrap",
    canonical,
    hash: sha256(encodeUtf8([canonical])),
    wrappingVersion: value.wrapping_version,
  }
}

function encryptAes256Gcm(input: AesEncryptionInput<{ readonly canonical: string }>): Uint8Array {
  requireLength(input.key, AES_256_KEY_BYTES, "invalid_key_length")
  requireLength(input.nonce, AES_GCM_NONCE_BYTES, "invalid_nonce_length")
  const cipher = createCipheriv("aes-256-gcm", input.key, input.nonce, {
    authTagLength: AES_GCM_TAG_BYTES,
  })
  cipher.setAAD(Buffer.from(input.aad.canonical, "utf8"))
  return Uint8Array.from(
    Buffer.concat([cipher.update(input.plaintext), cipher.final(), cipher.getAuthTag()]),
  )
}

function decryptAes256Gcm(input: AesDecryptionInput<{ readonly canonical: string }>): Uint8Array {
  requireLength(input.key, AES_256_KEY_BYTES, "invalid_key_length")
  requireLength(input.nonce, AES_GCM_NONCE_BYTES, "invalid_nonce_length")
  if (input.ciphertext.byteLength < AES_GCM_TAG_BYTES) {
    throw new WalletCryptoError("invalid_ciphertext_length")
  }
  const tagOffset = input.ciphertext.byteLength - AES_GCM_TAG_BYTES
  const decipher = createDecipheriv("aes-256-gcm", input.key, input.nonce, {
    authTagLength: AES_GCM_TAG_BYTES,
  })
  decipher.setAAD(Buffer.from(input.aad.canonical, "utf8"))
  decipher.setAuthTag(input.ciphertext.subarray(tagOffset))
  try {
    return Uint8Array.from(
      Buffer.concat([decipher.update(input.ciphertext.subarray(0, tagOffset)), decipher.final()]),
    )
  } catch (error) {
    if (error instanceof Error) throw new WalletCryptoError("authentication_failed")
    throw error
  }
}

export function encryptWalletBlob(input: WalletBlobEncryptionInput): Uint8Array {
  return encryptAes256Gcm(input)
}

export function decryptWalletBlob(input: WalletBlobDecryptionInput): Uint8Array {
  return decryptAes256Gcm(input)
}

export function wrapWalletDek(input: WalletDekWrappingInput): Uint8Array {
  requireLength(input.walletDek, AES_256_KEY_BYTES, "invalid_wallet_dek_length")
  return encryptAes256Gcm({
    key: input.kek,
    nonce: input.nonce,
    plaintext: input.walletDek,
    aad: input.aad,
  })
}

export function unwrapWalletDek(input: WalletDekUnwrappingInput): Uint8Array {
  if (input.aad.wrappingVersion !== input.expectedWrappingVersion) {
    throw new WalletCryptoError("wrapping_version_mismatch")
  }
  requireLength(input.wrappedDek, WRAPPED_DEK_BYTES, "invalid_wrapped_dek_length")
  return decryptAes256Gcm({
    key: input.kek,
    nonce: input.nonce,
    ciphertext: input.wrappedDek,
    aad: input.aad,
  })
}
