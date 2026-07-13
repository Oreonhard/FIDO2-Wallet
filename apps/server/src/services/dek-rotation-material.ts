import { Buffer } from "node:buffer"
import { randomBytes } from "node:crypto"
import type { Insertable } from "kysely"
import type {
  RotationCompleteRequest,
  RotationOptionsResponse,
} from "../../../../packages/protocol/src/future-schemas.ts"
import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createRecoveryKekMetadata,
  createRecoveryWrappingAad,
  createWalletBlobAad,
  encodeBytesToBase64Url,
  Sha256Base64UrlSchema,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { DatabaseIdSchemas } from "../db/ids.ts"
import type { WalletKeyWrappingTable, WalletRecoveryWrappingTable } from "../db/schema.ts"
import { expectedPrfInput, walletKekInfo } from "../wallet-completion/material.ts"
import { DekRotationError } from "./dek-rotation-errors.ts"

export function assertUniqueTargets(request: RotationCompleteRequest): void {
  const credentialIds = request.activeKeyWrappings.map((wrapping) => wrapping.credentialId)
  if (new Set(credentialIds).size !== credentialIds.length) {
    throw new DekRotationError("rotation_conflict")
  }
  const recoveryIds = request.activeRecoveryWrappings.map((wrapping) => wrapping.recoveryKeyId)
  if (new Set(recoveryIds).size !== recoveryIds.length) {
    throw new DekRotationError("rotation_conflict")
  }
}

export function assertWalletAad(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly request: RotationCompleteRequest
  readonly rpId: string
}): void {
  const expected = encodeBytesToBase64Url(
    createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: input.rpId,
      user_id: input.userId,
      wallet_id: input.walletId,
      wallet_version: input.request.walletVersion,
      blob_version: input.request.blobVersion,
      dek_id: input.request.dekId,
      aead_alg: input.request.aeadAlg,
    }).hash,
  )
  if (input.request.encryptedBlobAad !== expected) throw new DekRotationError("invalid_aad_hash")
}

export function keyWrappingRow(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly request: RotationCompleteRequest
  readonly wrapping: RotationCompleteRequest["activeKeyWrappings"][number]
  readonly rpId: string
}): Insertable<WalletKeyWrappingTable> {
  const prfInput = expectedPrfInput({
    userId: input.userId,
    walletId: input.walletId,
    credentialId: input.wrapping.credentialId,
    wrappingVersion: input.wrapping.wrappingVersion,
    rpId: input.rpId,
  })
  const prfInputHash = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url"))),
  )
  const expectedKdfInfo = kdfInfo(input)
  const kdfInfoHash = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(sha256(Buffer.from(expectedKdfInfo, "utf8"))),
  )
  if (input.wrapping.prfInput !== prfInput) throw new DekRotationError("invalid_aad_hash")
  if (input.wrapping.kdfInfo !== expectedKdfInfo) throw new DekRotationError("invalid_aad_hash")
  if (input.wrapping.wrappedDEKAad !== wrappingAad(input, prfInputHash, kdfInfoHash)) {
    throw new DekRotationError("invalid_aad_hash")
  }
  return {
    id: DatabaseIdSchemas.keyWrapping.parse(`wrapping_${randomBytes(18).toString("base64url")}`),
    user_id: input.userId,
    wallet_id: input.walletId,
    wallet_version: input.request.walletVersion,
    credential_id: input.wrapping.credentialId,
    dek_id: input.request.dekId,
    prf_input: input.wrapping.prfInput,
    prf_input_hash: prfInputHash,
    kdf_alg: input.wrapping.kdfAlg,
    kdf_info: expectedKdfInfo,
    kdf_info_hash: kdfInfoHash,
    wrapping_alg: input.wrapping.wrappingAlg,
    wrapping_version: input.wrapping.wrappingVersion,
    wrapped_dek: input.wrapping.wrappedDEK,
    wrapped_dek_nonce: input.wrapping.wrappedDEKNonce,
    wrapped_dek_aad_hash: input.wrapping.wrappedDEKAad,
    active: true,
    revoked_at: null,
  }
}

export function recoveryWrappingRow(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly request: RotationCompleteRequest
  readonly wrapping: RotationCompleteRequest["activeRecoveryWrappings"][number]
  readonly current: RotationOptionsResponse["recoveryWrappings"][number]
  readonly rpId: string
}): Insertable<WalletRecoveryWrappingTable> {
  if (
    input.wrapping.walletVersion !== input.request.walletVersion ||
    input.wrapping.dekId !== input.request.dekId
  ) {
    throw new DekRotationError("rotation_conflict")
  }
  if (
    input.wrapping.recoveryMethodType !== input.current.recoveryMethodType ||
    input.wrapping.kdfAlg !== input.current.kdfAlg ||
    input.wrapping.kdfInfo !== input.current.kdfInfo ||
    input.wrapping.wrappingAlg !== input.current.wrappingAlg ||
    input.wrapping.wrappingVersion !== input.current.wrappingVersion
  ) {
    throw new DekRotationError("invalid_aad_hash")
  }
  const metadata = createRecoveryKekMetadata({
    rpId: input.rpId,
    userId: input.userId,
    walletId: input.walletId,
    wrappingVersion: input.wrapping.wrappingVersion,
  })
  if (input.wrapping.kdfSalt !== metadata.kdfSalt || input.wrapping.kdfInfo !== metadata.kdfInfo) {
    throw new DekRotationError("invalid_aad_hash")
  }
  const expectedAad = encodeBytesToBase64Url(
    createRecoveryWrappingAad({
      purpose: "wallet-recovery-dek-wrap",
      rp_id: input.rpId,
      user_id: input.userId,
      wallet_id: input.walletId,
      recovery_key_id: input.wrapping.recoveryKeyId,
      recovery_method_type: input.wrapping.recoveryMethodType,
      wallet_version: input.request.walletVersion,
      wrapping_version: input.wrapping.wrappingVersion,
      wrapping_alg: input.wrapping.wrappingAlg,
      kdf_alg: input.wrapping.kdfAlg,
      kdf_salt_hash: metadata.kdfSalt,
      kdf_info_hash: metadata.kdfInfoHash,
      dek_id: input.request.dekId,
    }).hash,
  )
  if (input.wrapping.wrappedDEKAad !== expectedAad) {
    throw new DekRotationError("invalid_aad_hash")
  }
  return {
    id: DatabaseIdSchemas.recoveryWrapping.parse(
      `recovery_wrapping_${randomBytes(18).toString("base64url")}`,
    ),
    user_id: input.userId,
    wallet_id: input.walletId,
    wallet_version: input.request.walletVersion,
    dek_id: input.request.dekId,
    recovery_method_type: input.wrapping.recoveryMethodType,
    recovery_key_id: input.wrapping.recoveryKeyId,
    kdf_alg: input.wrapping.kdfAlg,
    kdf_salt: metadata.kdfSalt,
    kdf_info: metadata.kdfInfo,
    kdf_info_hash: metadata.kdfInfoHash,
    wrapping_alg: input.wrapping.wrappingAlg,
    wrapping_version: input.wrapping.wrappingVersion,
    wrapped_dek: input.wrapping.wrappedDEK,
    wrapped_dek_nonce: input.wrapping.wrappedDEKNonce,
    wrapped_dek_aad_hash: input.wrapping.wrappedDEKAad,
    active: true,
    revoked_at: null,
  }
}

function kdfInfo(input: Parameters<typeof keyWrappingRow>[0]): string {
  return walletKekInfo({
    rpId: input.rpId,
    userId: input.userId,
    walletId: input.walletId,
    credentialId: input.wrapping.credentialId,
    wrappingVersion: input.wrapping.wrappingVersion,
  })
}

function wrappingAad(
  input: Parameters<typeof keyWrappingRow>[0],
  prfInputHash: ReturnType<typeof Sha256Base64UrlSchema.parse>,
  kdfInfoHash: ReturnType<typeof Sha256Base64UrlSchema.parse>,
): string {
  return encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: input.rpId,
      user_id: input.userId,
      wallet_id: input.walletId,
      credential_id: input.wrapping.credentialId,
      prf_input_hash: prfInputHash,
      wrapping_version: input.wrapping.wrappingVersion,
      wrapping_alg: input.wrapping.wrappingAlg,
      kdf_alg: input.wrapping.kdfAlg,
      kdf_info_hash: kdfInfoHash,
      dek_id: input.request.dekId,
    }).hash,
  )
}

export function credentialIds(request: RotationCompleteRequest): readonly CredentialId[] {
  return request.activeKeyWrappings.map((wrapping) => wrapping.credentialId)
}
