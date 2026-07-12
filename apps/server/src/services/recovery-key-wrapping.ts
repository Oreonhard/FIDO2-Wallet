import { Buffer } from "node:buffer"
import { randomBytes } from "node:crypto"
import type {
  RecoveryCompleteRequest,
  RecoveryWrappingsRequest,
} from "../../../../packages/protocol/src/future-schemas.ts"
import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createRecoveryKekMetadata,
  createRecoveryWrappingAad,
  createWalletBlobAad,
  encodeBytesToBase64Url,
  RecoveryWrappingSchema,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { DatabaseIdSchemas } from "../db/ids.ts"
import { expectedPrfInput, walletKekInfo } from "../wallet-completion/material.ts"
import type { WalletCompletionKeyWrappingWrite } from "../wallet-completion/repositories.ts"
import { RecoveryError } from "./recovery-errors.ts"
import type { RecoveryWalletMaterial } from "./recovery-wrapping-service.ts"

const RANDOM_ID_BYTES = 18
export function recoveryMaterial(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly request: RecoveryWrappingsRequest
  readonly rpId: string
}): {
  readonly kdfInfoHash: string
} {
  const metadata = createRecoveryKekMetadata({
    rpId: input.rpId,
    userId: input.userId,
    walletId: input.walletId,
    wrappingVersion: input.request.wrappingVersion,
  })
  if (input.request.kdfSalt !== metadata.kdfSalt || input.request.kdfInfo !== metadata.kdfInfo) {
    throw new RecoveryError("invalid_aad_hash")
  }
  const wrappingAad = encodeBytesToBase64Url(
    createRecoveryWrappingAad({
      purpose: "wallet-recovery-dek-wrap",
      rp_id: input.rpId,
      user_id: input.userId,
      wallet_id: input.walletId,
      recovery_key_id: input.request.recoveryKeyId,
      recovery_method_type: input.request.recoveryMethodType,
      wallet_version: input.request.walletVersion,
      wrapping_version: input.request.wrappingVersion,
      wrapping_alg: input.request.wrappingAlg,
      kdf_alg: input.request.kdfAlg,
      kdf_salt_hash: metadata.kdfSalt,
      kdf_info_hash: metadata.kdfInfoHash,
      dek_id: input.request.dekId,
    }).hash,
  )
  if (input.request.wrappedDEKAad !== wrappingAad) throw new RecoveryError("invalid_aad_hash")
  return { kdfInfoHash: metadata.kdfInfoHash }
}

export function assertStoredRecoveryMaterial(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly wrapping: RecoveryWalletMaterial["recoveryWrappings"][number]
  readonly rpId: string
}): void {
  const recoveryWrapping = RecoveryWrappingSchema.safeParse({
    recoveryKeyId: input.wrapping.recoveryKeyId,
    recoveryMethodType: input.wrapping.recoveryMethodType,
    walletVersion: input.wrapping.walletVersion,
    dekId: input.wrapping.dekId,
    kdfAlg: input.wrapping.kdfAlg,
    kdfSalt: input.wrapping.kdfSalt,
    kdfInfo: input.wrapping.kdfInfo,
    wrappingAlg: input.wrapping.wrappingAlg,
    wrappingVersion: input.wrapping.wrappingVersion,
    wrappedDEK: input.wrapping.wrappedDek,
    wrappedDEKNonce: input.wrapping.wrappedDekNonce,
    wrappedDEKAad: input.wrapping.wrappedDekAadHash,
  })
  if (!recoveryWrapping.success) throw new RecoveryError("invalid_aad_hash")

  recoveryMaterial({
    userId: input.userId,
    walletId: input.walletId,
    rpId: input.rpId,
    request: recoveryWrapping.data,
  })
}

export function recoveryKeyWrappingFor(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly material: RecoveryWalletMaterial
  readonly request: RecoveryCompleteRequest
  readonly rpId: string
}): WalletCompletionKeyWrappingWrite {
  const kdfInfo = walletKekInfo({
    rpId: input.rpId,
    userId: input.userId,
    walletId: input.walletId,
    credentialId: input.credentialId,
    wrappingVersion: input.request.keyWrapping.wrappingVersion,
  })
  if (input.request.keyWrapping.kdfInfo !== kdfInfo) {
    throw new RecoveryError("invalid_aad_hash")
  }
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo)))
  const prfInput = expectedPrfInput({
    userId: input.userId,
    walletId: input.walletId,
    credentialId: input.credentialId,
    wrappingVersion: input.request.keyWrapping.wrappingVersion,
    rpId: input.rpId,
  })
  if (
    input.request.keyWrapping.credentialId !== input.credentialId ||
    input.request.keyWrapping.prfInput !== prfInput
  ) {
    throw new RecoveryError("invalid_aad_hash")
  }
  const prfInputHash = encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url")))
  const walletAad = encodeBytesToBase64Url(
    createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: input.rpId,
      user_id: input.userId,
      wallet_id: input.walletId,
      wallet_version: input.material.walletVersion,
      blob_version: input.material.blobVersion,
      dek_id: input.material.dekId,
      aead_alg: input.material.aeadAlg,
    }).hash,
  )
  const wrappingAad = encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: input.rpId,
      user_id: input.userId,
      wallet_id: input.walletId,
      credential_id: input.credentialId,
      prf_input_hash: prfInputHash,
      wrapping_version: input.request.keyWrapping.wrappingVersion,
      wrapping_alg: input.request.keyWrapping.wrappingAlg,
      kdf_alg: input.request.keyWrapping.kdfAlg,
      kdf_info_hash: kdfInfoHash,
      dek_id: input.material.dekId,
    }).hash,
  )
  if (
    input.material.encryptedBlobAad !== walletAad ||
    input.request.keyWrapping.wrappedDEKAad !== wrappingAad
  ) {
    throw new RecoveryError("invalid_aad_hash")
  }
  return {
    id: DatabaseIdSchemas.keyWrapping.parse(
      `wrapping_${randomBytes(RANDOM_ID_BYTES).toString("base64url")}`,
    ),
    userId: input.userId,
    walletId: input.walletId,
    walletVersion: input.material.walletVersion,
    credentialId: input.credentialId,
    dekId: input.material.dekId,
    prfInput,
    prfInputHash,
    kdfAlg: input.request.keyWrapping.kdfAlg,
    kdfInfo,
    kdfInfoHash,
    wrappingAlg: input.request.keyWrapping.wrappingAlg,
    wrappingVersion: input.request.keyWrapping.wrappingVersion,
    wrappedDek: input.request.keyWrapping.wrappedDEK,
    wrappedDekNonce: input.request.keyWrapping.wrappedDEKNonce,
    wrappedDekAadHash: input.request.keyWrapping.wrappedDEKAad,
  }
}
