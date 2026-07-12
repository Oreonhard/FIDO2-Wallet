import { Buffer } from "node:buffer"
import { randomBytes } from "node:crypto"
import type {
  RecoveryCompleteRequest,
  RecoveryWrappingsRequest,
} from "../../../../packages/protocol/src/future-schemas.ts"
import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createWalletBlobAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { DatabaseIdSchemas } from "../db/ids.ts"
import { expectedPrfInput } from "../wallet-completion/material.ts"
import type { WalletCompletionKeyWrappingWrite } from "../wallet-completion/repositories.ts"
import { RecoveryError } from "./recovery-errors.ts"
import type { RecoveryWalletMaterial } from "./recovery-wrapping-service.ts"

const RANDOM_ID_BYTES = 18

export function recoveryMaterial(request: RecoveryWrappingsRequest): {
  readonly kdfInfoHash: string
} {
  return { kdfInfoHash: encodeBytesToBase64Url(sha256(Buffer.from(request.kdfInfo))) }
}

export function recoveryKeyWrappingFor(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly material: RecoveryWalletMaterial
  readonly request: RecoveryCompleteRequest
  readonly rpId: string
}): WalletCompletionKeyWrappingWrite {
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(input.request.keyWrapping.kdfInfo)))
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
    kdfInfo: input.request.keyWrapping.kdfInfo,
    kdfInfoHash,
    wrappingAlg: input.request.keyWrapping.wrappingAlg,
    wrappingVersion: input.request.keyWrapping.wrappingVersion,
    wrappedDek: input.request.keyWrapping.wrappedDEK,
    wrappedDekNonce: input.request.keyWrapping.wrappedDEKNonce,
    wrappedDekAadHash: input.request.keyWrapping.wrappedDEKAad,
  }
}
