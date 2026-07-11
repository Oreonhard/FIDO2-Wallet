import type { Kysely, Transaction } from "kysely"
import { sql } from "kysely"
import {
  type DekId,
  DekIdSchema,
  type UserId,
  type WalletId,
  WalletIdSchema,
  type WrappingVersion,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas, type RecoveryKeyId, type RecoveryWrappingId } from "../db/ids.ts"
import type { Database } from "../db/schema.ts"
import type { WrappingCasResult } from "./wallet-key-wrappings-repository.ts"
import { lockOwnedWalletAtVersion } from "./wallet-serialization.ts"

export type RecoveryWrappingWrite = {
  readonly id: RecoveryWrappingId
  readonly userId: UserId
  readonly walletId: WalletId
  readonly walletVersion: number
  readonly dekId: DekId
  readonly recoveryMethodType: "random_code"
  readonly recoveryKeyId: RecoveryKeyId
  readonly kdfAlg: "HKDF-SHA256"
  readonly kdfSalt: string
  readonly kdfInfo: string
  readonly kdfInfoHash: string
  readonly wrappingAlg: "AES-GCM-256"
  readonly wrappingVersion: WrappingVersion
  readonly wrappedDek: string
  readonly wrappedDekNonce: string
  readonly wrappedDekAadHash: string
}

export type StoredRecoveryWrapping = RecoveryWrappingWrite & { readonly active: boolean }

async function insertWrapping(
  database: Kysely<Database> | Transaction<Database>,
  input: RecoveryWrappingWrite,
): Promise<void> {
  await database
    .insertInto("wallet_recovery_wrappings")
    .values({
      id: input.id,
      user_id: input.userId,
      wallet_id: input.walletId,
      wallet_version: input.walletVersion,
      dek_id: input.dekId,
      recovery_method_type: input.recoveryMethodType,
      recovery_key_id: input.recoveryKeyId,
      kdf_alg: input.kdfAlg,
      kdf_salt: input.kdfSalt,
      kdf_info: input.kdfInfo,
      kdf_info_hash: input.kdfInfoHash,
      wrapping_alg: input.wrappingAlg,
      wrapping_version: input.wrappingVersion,
      wrapped_dek: input.wrappedDek,
      wrapped_dek_nonce: input.wrappedDekNonce,
      wrapped_dek_aad_hash: input.wrappedDekAadHash,
      active: true,
      revoked_at: null,
    })
    .execute()
}

export class WalletRecoveryWrappingsRepository {
  readonly #database: Kysely<Database>

  constructor(database: Kysely<Database>) {
    this.#database = database
  }

  async create(input: RecoveryWrappingWrite): Promise<boolean> {
    return this.#database.transaction().execute(async (transaction) => {
      const ownsWalletVersion = await lockOwnedWalletAtVersion(transaction, {
        userId: input.userId,
        walletId: input.walletId,
        expectedWalletVersion: input.walletVersion,
      })
      if (!ownsWalletVersion) return false
      await insertWrapping(transaction, input)
      return true
    })
  }

  async replaceActive(
    input: RecoveryWrappingWrite & { readonly expectedWrappingVersion: WrappingVersion },
  ): Promise<WrappingCasResult> {
    if (input.wrappingVersion !== input.expectedWrappingVersion + 1) {
      return { kind: "conflict_or_not_found" }
    }
    return this.#database.transaction().execute(async (transaction) => {
      const ownsWalletVersion = await lockOwnedWalletAtVersion(transaction, {
        userId: input.userId,
        walletId: input.walletId,
        expectedWalletVersion: input.walletVersion,
      })
      if (!ownsWalletVersion) return { kind: "conflict_or_not_found" }
      const revoked = await transaction
        .updateTable("wallet_recovery_wrappings")
        .set({ active: false, revoked_at: sql`now()` })
        .where("user_id", "=", input.userId)
        .where("wallet_id", "=", input.walletId)
        .where("recovery_key_id", "=", input.recoveryKeyId)
        .where("dek_id", "=", input.dekId)
        .where("wallet_version", "=", input.walletVersion)
        .where("wrapping_version", "=", input.expectedWrappingVersion)
        .where("active", "=", true)
        .returning("id")
        .executeTakeFirst()
      if (revoked === undefined) return { kind: "conflict_or_not_found" }
      await insertWrapping(transaction, input)
      return { kind: "updated", wrappingVersion: input.wrappingVersion }
    })
  }

  async findActiveForWallet(
    userId: UserId,
    walletId: WalletId,
  ): Promise<readonly StoredRecoveryWrapping[]> {
    const rows = await this.#database
      .selectFrom("wallet_recovery_wrappings")
      .selectAll()
      .where("user_id", "=", userId)
      .where("wallet_id", "=", walletId)
      .where("active", "=", true)
      .orderBy("recovery_key_id")
      .execute()
    return rows.map((row) => ({
      id: DatabaseIdSchemas.recoveryWrapping.parse(row.id),
      userId,
      walletId: WalletIdSchema.parse(row.wallet_id),
      walletVersion: row.wallet_version,
      dekId: DekIdSchema.parse(row.dek_id),
      recoveryMethodType: row.recovery_method_type,
      recoveryKeyId: DatabaseIdSchemas.recoveryKey.parse(row.recovery_key_id),
      kdfAlg: row.kdf_alg,
      kdfSalt: row.kdf_salt,
      kdfInfo: row.kdf_info,
      kdfInfoHash: row.kdf_info_hash,
      wrappingAlg: row.wrapping_alg,
      wrappingVersion: WrappingVersionSchema.parse(row.wrapping_version),
      wrappedDek: row.wrapped_dek,
      wrappedDekNonce: row.wrapped_dek_nonce,
      wrappedDekAadHash: row.wrapped_dek_aad_hash,
      active: row.active,
    }))
  }
}
