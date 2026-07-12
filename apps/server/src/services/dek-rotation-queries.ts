import type { Kysely, Transaction } from "kysely"
import { RecoveryWrappingSchema } from "../../../../packages/protocol/src/crypto-schemas.ts"
import type { RotationOptionsResponse } from "../../../../packages/protocol/src/future-schemas.ts"
import {
  CredentialIdSchema,
  type UserId,
  type WalletId,
} from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"

export async function activeCredentialTargets(
  database: Kysely<Database> | Transaction<Database>,
  userId: UserId,
  walletId: WalletId,
): Promise<RotationOptionsResponse["activeCredentials"]> {
  const rows = await database
    .selectFrom("wallet_key_wrappings as wrapping")
    .innerJoin("webauthn_credentials as credential", (join) =>
      join
        .onRef("credential.id", "=", "wrapping.credential_id")
        .onRef("credential.user_id", "=", "wrapping.user_id"),
    )
    .select("wrapping.credential_id")
    .where("wrapping.user_id", "=", userId)
    .where("wrapping.wallet_id", "=", walletId)
    .where("wrapping.active", "=", true)
    .where("credential.revoked_at", "is", null)
    .orderBy("wrapping.credential_id")
    .execute()
  return rows.map((row) => ({
    type: "public-key",
    id: CredentialIdSchema.parse(row.credential_id),
  }))
}

export async function activeRecoveryTargets(
  database: Kysely<Database> | Transaction<Database>,
  userId: UserId,
  walletId: WalletId,
): Promise<RotationOptionsResponse["recoveryWrappings"]> {
  const rows = await database
    .selectFrom("wallet_recovery_wrappings")
    .selectAll()
    .where("user_id", "=", userId)
    .where("wallet_id", "=", walletId)
    .where("active", "=", true)
    .orderBy("recovery_key_id")
    .execute()
  return rows.map((row) =>
    RecoveryWrappingSchema.parse({
      recoveryKeyId: row.recovery_key_id,
      recoveryMethodType: row.recovery_method_type,
      walletVersion: row.wallet_version,
      dekId: row.dek_id,
      kdfAlg: row.kdf_alg,
      kdfSalt: row.kdf_salt,
      kdfInfo: row.kdf_info,
      wrappingAlg: row.wrapping_alg,
      wrappingVersion: row.wrapping_version,
      wrappedDEK: row.wrapped_dek,
      wrappedDEKNonce: row.wrapped_dek_nonce,
      wrappedDEKAad: row.wrapped_dek_aad_hash,
    }),
  )
}
