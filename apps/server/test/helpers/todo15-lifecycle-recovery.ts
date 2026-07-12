import { Buffer } from "node:buffer"
import type { Kysely } from "kysely"
import { type DekId, WrappingVersionSchema } from "../../../../packages/protocol/src/ids.ts"
import {
  createRecoveryWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { DatabaseIdSchemas } from "../../src/db/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import { WalletRecoveryWrappingsRepository } from "../../src/repositories/wallet-recovery-wrappings-repository.ts"
import {
  HASH_32,
  NEW_BLOB,
  NONCE_12,
  OLD_BLOB,
  RP_ID,
  TODO15_NEW_DEK,
  TODO15_USER,
  TODO15_WALLET,
} from "./todo15-lifecycle-fixture.ts"

const RECOVERY_KEY_ID = DatabaseIdSchemas.recoveryKey.parse("recovery_todo15")
const RECOVERY_KDF_INFO = `wallet-recovery:v1:${RP_ID}:${TODO15_USER}:${TODO15_WALLET}:1`

export function recoveryRotationPayload() {
  const walletVersion = 2
  const kdfSalt = encodeBytesToBase64Url(
    sha256(Buffer.from(`wallet-recovery-kek-salt:v1${RP_ID}${TODO15_USER}${TODO15_WALLET}`)),
  )
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(RECOVERY_KDF_INFO, "utf8")))
  return {
    recoveryKeyId: RECOVERY_KEY_ID,
    recoveryMethodType: "random_code",
    walletVersion,
    dekId: TODO15_NEW_DEK,
    kdfAlg: "HKDF-SHA256",
    kdfSalt,
    kdfInfo: RECOVERY_KDF_INFO,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: NEW_BLOB,
    wrappedDEKNonce: NONCE_12,
    wrappedDEKAad: encodeBytesToBase64Url(
      createRecoveryWrappingAad({
        purpose: "wallet-recovery-dek-wrap",
        rp_id: RP_ID,
        user_id: TODO15_USER,
        wallet_id: TODO15_WALLET,
        recovery_key_id: RECOVERY_KEY_ID,
        recovery_method_type: "random_code",
        wallet_version: walletVersion,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_salt_hash: kdfSalt,
        kdf_info_hash: kdfInfoHash,
        dek_id: TODO15_NEW_DEK,
      }).hash,
    ),
  } as const
}

export async function seedRecoveryWrapping(
  database: Kysely<Database>,
  dekId: DekId,
  walletVersion: number,
): Promise<void> {
  await new WalletRecoveryWrappingsRepository(database).create({
    id: DatabaseIdSchemas.recoveryWrapping.parse("recovery_wrapping_todo15_old"),
    userId: TODO15_USER,
    walletId: TODO15_WALLET,
    walletVersion,
    dekId,
    recoveryMethodType: "random_code",
    recoveryKeyId: RECOVERY_KEY_ID,
    kdfAlg: "HKDF-SHA256",
    kdfSalt: recoveryRotationPayload().kdfSalt,
    kdfInfo: RECOVERY_KDF_INFO,
    kdfInfoHash: encodeBytesToBase64Url(sha256(Buffer.from(RECOVERY_KDF_INFO))),
    wrappingAlg: "AES-GCM-256",
    wrappingVersion: WrappingVersionSchema.parse(1),
    wrappedDek: OLD_BLOB,
    wrappedDekNonce: NONCE_12,
    wrappedDekAadHash: HASH_32,
  })
}
