import { Buffer } from "node:buffer"
import {
  type CredentialId,
  type UserId,
  type WalletId,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createWalletBlobAad,
  derivePrfInput,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import type { WalletCompleteRequest } from "../../../../packages/protocol/src/schemas.ts"
import { WalletCompletionError } from "./errors.ts"

export type CompletionMaterial = {
  readonly prfInputHash: string
  readonly kdfInfoHash: string
}

export function completionMaterial(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly request: WalletCompleteRequest
  readonly rpId: string
}): CompletionMaterial {
  const expectedInput = expectedPrfInput({
    userId: input.userId,
    walletId: input.walletId,
    credentialId: input.request.keyWrapping.credentialId,
    wrappingVersion: input.request.keyWrapping.wrappingVersion,
    rpId: input.rpId,
  })
  if (input.request.keyWrapping.prfInput !== expectedInput) {
    throw new WalletCompletionError("credential_map_mismatch")
  }
  const prfInputHash = encodeBytesToBase64Url(
    sha256(Buffer.from(input.request.keyWrapping.prfInput, "base64url")),
  )
  const kdfInfo = walletKekInfo({
    rpId: input.rpId,
    userId: input.userId,
    walletId: input.walletId,
    credentialId: input.request.keyWrapping.credentialId,
    wrappingVersion: input.request.keyWrapping.wrappingVersion,
  })
  if (input.request.keyWrapping.kdfInfo !== kdfInfo) {
    throw new WalletCompletionError("invalid_aad_hash")
  }
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8")))
  const walletAad = encodeBytesToBase64Url(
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
  const wrappingAad = encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: input.rpId,
      user_id: input.userId,
      wallet_id: input.walletId,
      credential_id: input.request.keyWrapping.credentialId,
      prf_input_hash: prfInputHash,
      wrapping_version: input.request.keyWrapping.wrappingVersion,
      wrapping_alg: input.request.keyWrapping.wrappingAlg,
      kdf_alg: input.request.keyWrapping.kdfAlg,
      kdf_info_hash: kdfInfoHash,
      dek_id: input.request.dekId,
    }).hash,
  )
  if (input.request.encryptedBlobAad !== walletAad) {
    throw new WalletCompletionError("invalid_aad_hash")
  }
  if (input.request.keyWrapping.wrappedDEKAad !== wrappingAad) {
    throw new WalletCompletionError("invalid_aad_hash")
  }
  return { prfInputHash, kdfInfoHash }
}

export function expectedPrfInput(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly wrappingVersion: number
  readonly rpId: string
}): string {
  return encodeBytesToBase64Url(
    derivePrfInput({
      rpId: input.rpId,
      walletId: input.walletId,
      credentialId: input.credentialId,
      wrappingVersion: WrappingVersionSchema.parse(input.wrappingVersion),
      clientRandom: labeledRandom("client", input),
      serverRandom: labeledRandom("server", input),
    }),
  )
}

function labeledRandom(
  label: "client" | "server",
  input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly credentialId: CredentialId
    readonly wrappingVersion: number
    readonly rpId: string
  },
): Uint8Array {
  return sha256(
    Buffer.from(
      [
        "wallet-prf-self-test-random:v1",
        label,
        input.rpId,
        input.userId,
        input.walletId,
        input.credentialId,
        input.wrappingVersion.toString(10),
      ].join("\u0000"),
      "utf8",
    ),
  )
}

export function walletKekInfo(input: {
  readonly rpId: string
  readonly userId: UserId
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly wrappingVersion: number
}): string {
  return [
    "wallet-kek:v1",
    input.rpId,
    input.userId,
    input.walletId,
    input.credentialId,
    input.wrappingVersion.toString(10),
  ].join("")
}
