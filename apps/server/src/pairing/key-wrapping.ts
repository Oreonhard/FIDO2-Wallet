import { Buffer } from "node:buffer"
import { randomBytes } from "node:crypto"
import type { DekId } from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  encodeBytesToBase64Url,
  Sha256Base64UrlSchema,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { DatabaseIdSchemas } from "../db/ids.ts"
import type { KeyWrappingWrite } from "../repositories/wallet-key-wrappings-repository.ts"
import { expectedPrfInput, walletKekInfo } from "../wallet-completion/material.ts"
import { PairingError } from "./errors.ts"
import type { PairingCompleteRequest } from "./schema-types.ts"
import type { StoredPairingSession } from "./service.ts"

export function pairingKeyWrappingFor(input: {
  readonly userId: StoredPairingSession["userId"]
  readonly session: StoredPairingSession
  readonly dekId: DekId
  readonly keyWrapping: PairingCompleteRequest["keyWrapping"]
  readonly rpId: string
}): KeyWrappingWrite {
  const prfInput = expectedPrfInput({
    userId: input.userId,
    walletId: input.session.walletId,
    credentialId: input.keyWrapping.credentialId,
    wrappingVersion: input.keyWrapping.wrappingVersion,
    rpId: input.rpId,
  })
  if (input.keyWrapping.prfInput !== prfInput) throw new PairingError("invalid_aad_hash")
  const prfInputHash = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url"))),
  )
  const kdfInfo = walletKekInfo({
    rpId: input.rpId,
    userId: input.userId,
    walletId: input.session.walletId,
    credentialId: input.keyWrapping.credentialId,
    wrappingVersion: input.keyWrapping.wrappingVersion,
  })
  if (input.keyWrapping.kdfInfo !== kdfInfo) throw new PairingError("invalid_aad_hash")
  const kdfInfoHash = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8"))),
  )
  const wrappedDekAad = encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: input.rpId,
      user_id: input.userId,
      wallet_id: input.session.walletId,
      credential_id: input.keyWrapping.credentialId,
      prf_input_hash: prfInputHash,
      wrapping_version: input.keyWrapping.wrappingVersion,
      wrapping_alg: input.keyWrapping.wrappingAlg,
      kdf_alg: input.keyWrapping.kdfAlg,
      kdf_info_hash: kdfInfoHash,
      dek_id: input.dekId,
    }).hash,
  )
  if (input.keyWrapping.wrappedDEKAad !== wrappedDekAad) {
    throw new PairingError("invalid_aad_hash")
  }
  return {
    id: DatabaseIdSchemas.keyWrapping.parse(`wrapping_${randomBytes(18).toString("base64url")}`),
    userId: input.userId,
    walletId: input.session.walletId,
    walletVersion: input.session.walletVersion,
    credentialId: input.keyWrapping.credentialId,
    dekId: input.dekId,
    prfInput,
    prfInputHash,
    kdfAlg: input.keyWrapping.kdfAlg,
    kdfInfo,
    kdfInfoHash,
    wrappingAlg: input.keyWrapping.wrappingAlg,
    wrappedDek: input.keyWrapping.wrappedDEK,
    wrappedDekNonce: input.keyWrapping.wrappedDEKNonce,
    wrappedDekAadHash: wrappedDekAad,
    wrappingVersion: input.keyWrapping.wrappingVersion,
  }
}
