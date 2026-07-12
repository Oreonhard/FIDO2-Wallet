import { Buffer } from "node:buffer"
import { randomBytes } from "node:crypto"
import type { DekId } from "../../../../packages/protocol/src/ids.ts"
import { encodeBytesToBase64Url, sha256 } from "../../../../packages/protocol/src/index.ts"
import { DatabaseIdSchemas } from "../db/ids.ts"
import type { KeyWrappingWrite } from "../repositories/wallet-key-wrappings-repository.ts"
import type { PairingCompleteRequest } from "./schema-types.ts"
import type { StoredPairingSession } from "./service.ts"

export function pairingKeyWrappingFor(input: {
  readonly userId: StoredPairingSession["userId"]
  readonly session: StoredPairingSession
  readonly dekId: DekId
  readonly keyWrapping: PairingCompleteRequest["keyWrapping"]
}): KeyWrappingWrite {
  return {
    id: DatabaseIdSchemas.keyWrapping.parse(`wrapping_${randomBytes(18).toString("base64url")}`),
    userId: input.userId,
    walletId: input.session.walletId,
    walletVersion: input.session.walletVersion,
    credentialId: input.keyWrapping.credentialId,
    dekId: input.dekId,
    prfInput: input.keyWrapping.prfInput,
    prfInputHash: encodeBytesToBase64Url(sha256(Buffer.from(input.keyWrapping.prfInput))),
    kdfAlg: input.keyWrapping.kdfAlg,
    kdfInfo: input.keyWrapping.kdfInfo,
    kdfInfoHash: encodeBytesToBase64Url(sha256(Buffer.from(input.keyWrapping.kdfInfo))),
    wrappingAlg: input.keyWrapping.wrappingAlg,
    wrappedDek: input.keyWrapping.wrappedDEK,
    wrappedDekNonce: input.keyWrapping.wrappedDEKNonce,
    wrappedDekAadHash: input.keyWrapping.wrappedDEKAad,
    wrappingVersion: input.keyWrapping.wrappingVersion,
  }
}
