import { Buffer } from "node:buffer"
import {
  type CredentialId,
  type DekId,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createWalletBlobAad,
  encodeBytesToBase64Url,
  Sha256Base64UrlSchema,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { expectedPrfInput } from "../../src/wallet-completion/material.ts"
import {
  NEW_BLOB,
  NONCE_12,
  RP_ID,
  TODO15_USER,
  TODO15_WALLET,
} from "./todo15-lifecycle-fixture.ts"

type DekAadInput = {
  readonly credentialId: CredentialId
  readonly dekId: DekId
  readonly prfInputHash: ReturnType<typeof Sha256Base64UrlSchema.parse>
  readonly kdfInfoHash: ReturnType<typeof Sha256Base64UrlSchema.parse>
  readonly wrappingVersion: number
}

export function walletAad(dekId: DekId, walletVersion: number, blobVersion: number): string {
  return encodeBytesToBase64Url(
    createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: RP_ID,
      user_id: TODO15_USER,
      wallet_id: TODO15_WALLET,
      wallet_version: walletVersion,
      blob_version: blobVersion,
      dek_id: dekId,
      aead_alg: "AES-GCM-256",
    }).hash,
  )
}

export function keyWrappingPayload(credentialId: CredentialId, dekId: DekId) {
  const fields = keyWrappingFields(credentialId, dekId)
  return {
    credentialId,
    prfInput: fields.prfInput,
    kdfAlg: fields.kdfAlg,
    kdfInfo: fields.kdfInfo,
    wrappingAlg: fields.wrappingAlg,
    wrappingVersion: fields.wrappingVersion,
    wrappedDEK: fields.wrappedDEK,
    wrappedDEKNonce: fields.wrappedDEKNonce,
    wrappedDEKAad: fields.wrappedDEKAad,
  }
}

export function keyWrappingFields(credentialId: CredentialId, dekId: DekId) {
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const prfInput = expectedPrfInput({
    userId: TODO15_USER,
    walletId: TODO15_WALLET,
    credentialId,
    wrappingVersion,
    rpId: RP_ID,
  })
  const kdfInfo = ["wallet-kek:v1", RP_ID, TODO15_USER, TODO15_WALLET, credentialId, "1"].join("")
  const prfInputHash = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url"))),
  )
  const kdfInfoHash = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo))),
  )
  const aad = Sha256Base64UrlSchema.parse(
    dekAad({ credentialId, dekId, prfInputHash, kdfInfoHash, wrappingVersion }),
  )
  return {
    prfInput,
    prfInputHash,
    kdfAlg: "HKDF-SHA256" as const,
    kdfInfo,
    kdfInfoHash,
    wrappingAlg: "AES-GCM-256" as const,
    wrappingVersion,
    wrappedDEK: NEW_BLOB,
    wrappedDek: NEW_BLOB,
    wrappedDEKNonce: NONCE_12,
    wrappedDekNonce: NONCE_12,
    wrappedDEKAad: aad,
    wrappedDekAadHash: aad,
  }
}

function dekAad(input: DekAadInput): string {
  return encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: RP_ID,
      user_id: TODO15_USER,
      wallet_id: TODO15_WALLET,
      credential_id: input.credentialId,
      prf_input_hash: input.prfInputHash,
      wrapping_version: WrappingVersionSchema.parse(input.wrappingVersion),
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_info_hash: input.kdfInfoHash,
      dek_id: input.dekId,
    }).hash,
  )
}
