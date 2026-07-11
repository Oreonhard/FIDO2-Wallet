import type { Kysely, Transaction } from "kysely"
import { sql } from "kysely"
import {
  type CredentialId,
  CredentialIdSchema,
  type DekId,
  DekIdSchema,
  type UserId,
  type WalletId,
  WalletIdSchema,
  type WrappingVersion,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas, type KeyWrappingId } from "../db/ids.ts"
import type { Database } from "../db/schema.ts"
import { lockOwnedWalletAtVersion } from "./wallet-serialization.ts"

export type KeyWrappingWrite = {
  readonly id: KeyWrappingId
  readonly userId: UserId
  readonly walletId: WalletId
  readonly walletVersion: number
  readonly credentialId: CredentialId
  readonly dekId: DekId
  readonly prfInput: string
  readonly prfInputHash: string
  readonly kdfAlg: "HKDF-SHA256"
  readonly kdfInfo: string
  readonly kdfInfoHash: string
  readonly wrappingAlg: "AES-GCM-256"
  readonly wrappingVersion: WrappingVersion
  readonly wrappedDek: string
  readonly wrappedDekNonce: string
  readonly wrappedDekAadHash: string
}

export type StoredKeyWrapping = KeyWrappingWrite & {
  readonly active: boolean
}

export type WrappingCasResult =
  | { readonly kind: "updated"; readonly wrappingVersion: WrappingVersion }
  | { readonly kind: "conflict_or_not_found" }

async function credentialOwnedByUser(
  transaction: Transaction<Database>,
  input: KeyWrappingWrite,
): Promise<boolean> {
  const credential = await transaction
    .selectFrom("webauthn_credentials")
    .select("id")
    .where("id", "=", input.credentialId)
    .where("user_id", "=", input.userId)
    .executeTakeFirst()
  return credential !== undefined
}

async function insertWrapping(
  database: Kysely<Database> | Transaction<Database>,
  input: KeyWrappingWrite,
): Promise<void> {
  await database
    .insertInto("wallet_key_wrappings")
    .values({
      id: input.id,
      user_id: input.userId,
      wallet_id: input.walletId,
      wallet_version: input.walletVersion,
      credential_id: input.credentialId,
      dek_id: input.dekId,
      prf_input: input.prfInput,
      prf_input_hash: input.prfInputHash,
      kdf_alg: input.kdfAlg,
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

export class WalletKeyWrappingsRepository {
  readonly #database: Kysely<Database> | Transaction<Database>

  constructor(database: Kysely<Database> | Transaction<Database>) {
    this.#database = database
  }

  async create(input: KeyWrappingWrite): Promise<boolean> {
    return this.#database.transaction().execute(async (transaction) => {
      const ownsWalletVersion = await lockOwnedWalletAtVersion(transaction, {
        userId: input.userId,
        walletId: input.walletId,
        expectedWalletVersion: input.walletVersion,
      })
      if (!ownsWalletVersion || !(await credentialOwnedByUser(transaction, input))) return false
      await insertWrapping(transaction, input)
      return true
    })
  }

  async replaceActive(
    input: KeyWrappingWrite & { readonly expectedWrappingVersion: WrappingVersion },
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
      if (!ownsWalletVersion || !(await credentialOwnedByUser(transaction, input))) {
        return { kind: "conflict_or_not_found" }
      }
      const revoked = await transaction
        .updateTable("wallet_key_wrappings")
        .set({ active: false, revoked_at: sql`now()` })
        .where("user_id", "=", input.userId)
        .where("wallet_id", "=", input.walletId)
        .where("credential_id", "=", input.credentialId)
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
  ): Promise<readonly StoredKeyWrapping[]> {
    const rows = await this.#database
      .selectFrom("wallet_key_wrappings")
      .selectAll()
      .where("user_id", "=", userId)
      .where("wallet_id", "=", walletId)
      .where("active", "=", true)
      .orderBy("credential_id")
      .execute()
    return rows.map((row) => ({
      id: DatabaseIdSchemas.keyWrapping.parse(row.id),
      userId,
      walletId: WalletIdSchema.parse(row.wallet_id),
      walletVersion: row.wallet_version,
      credentialId: CredentialIdSchema.parse(row.credential_id),
      dekId: DekIdSchema.parse(row.dek_id),
      prfInput: row.prf_input,
      prfInputHash: row.prf_input_hash,
      kdfAlg: row.kdf_alg,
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
