import type { Kysely, Transaction } from "kysely"
import { sql } from "kysely"
import {
  type DekId,
  DekIdSchema,
  type UserId,
  UserIdSchema,
  type WalletId,
  WalletIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"
import { lockOwnedWalletAtVersion } from "./wallet-serialization.ts"

export type WalletStatus = "initializing" | "active" | "rotating" | "revoked"

export type StoredWallet = {
  readonly id: WalletId
  readonly userId: UserId
  readonly walletVersion: number
  readonly encryptedBlob: string | null
  readonly encryptedBlobNonce: string | null
  readonly encryptedBlobAadHash: string | null
  readonly blobVersion: number | null
  readonly aeadAlg: "AES-GCM-256" | null
  readonly dekId: DekId | null
  readonly status: WalletStatus
}

export type WalletCasResult =
  | { readonly kind: "updated"; readonly walletVersion: number }
  | { readonly kind: "conflict_or_not_found" }

export type WalletCiphertextUpdate = {
  readonly encryptedBlob: string
  readonly encryptedBlobNonce: string
  readonly encryptedBlobAadHash: string
  readonly blobVersion: number
  readonly aeadAlg: "AES-GCM-256"
  readonly dekId: DekId
}

export class WalletsRepository {
  readonly #database: Kysely<Database> | Transaction<Database>

  constructor(database: Kysely<Database> | Transaction<Database>) {
    this.#database = database
  }

  async create(input: {
    readonly id: WalletId
    readonly userId: UserId
    readonly status: WalletStatus
  }): Promise<boolean> {
    const inserted = await this.#database
      .insertInto("wallets")
      .values({ id: input.id, user_id: input.userId, status: input.status, wallet_version: 1 })
      .onConflict((conflict) => conflict.column("id").doNothing())
      .returning("id")
      .executeTakeFirst()
    return inserted !== undefined
  }

  async findById(userId: UserId, walletId: WalletId): Promise<StoredWallet | undefined> {
    const row = await this.#database
      .selectFrom("wallets")
      .selectAll()
      .where("id", "=", walletId)
      .where("user_id", "=", userId)
      .executeTakeFirst()
    if (row === undefined) return undefined
    return {
      id: WalletIdSchema.parse(row.id),
      userId: UserIdSchema.parse(row.user_id),
      walletVersion: row.wallet_version,
      encryptedBlob: row.encrypted_blob,
      encryptedBlobNonce: row.encrypted_blob_nonce,
      encryptedBlobAadHash: row.encrypted_blob_aad_hash,
      blobVersion: row.blob_version,
      aeadAlg: row.aead_alg,
      dekId: row.dek_id === null ? null : DekIdSchema.parse(row.dek_id),
      status: row.status,
    }
  }

  async compareAndSwap(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly expectedWalletVersion: number
    readonly ciphertext: WalletCiphertextUpdate
    readonly status: WalletStatus
  }): Promise<WalletCasResult> {
    if (canStartTransaction(this.#database)) {
      return this.#database
        .transaction()
        .execute((transaction) => this.compareAndSwapInTransaction(transaction, input))
    }
    return this.compareAndSwapInTransaction(this.#database, input)
  }

  async completeInitial(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly expectedWalletVersion: number
    readonly ciphertext: WalletCiphertextUpdate
    readonly status: "active"
  }): Promise<WalletCasResult> {
    if (canStartTransaction(this.#database)) {
      return this.#database
        .transaction()
        .execute((transaction) => this.completeInitialInTransaction(transaction, input))
    }
    return this.completeInitialInTransaction(this.#database, input)
  }

  private async completeInitialInTransaction(
    transaction: Transaction<Database>,
    input: {
      readonly userId: UserId
      readonly walletId: WalletId
      readonly expectedWalletVersion: number
      readonly ciphertext: WalletCiphertextUpdate
      readonly status: "active"
    },
  ): Promise<WalletCasResult> {
    const ownsWalletVersion = await lockOwnedWalletAtVersion(transaction, input)
    if (!ownsWalletVersion) return { kind: "conflict_or_not_found" }

    const updated = await transaction
      .updateTable("wallets")
      .set({
        encrypted_blob: input.ciphertext.encryptedBlob,
        encrypted_blob_nonce: input.ciphertext.encryptedBlobNonce,
        encrypted_blob_aad_hash: input.ciphertext.encryptedBlobAadHash,
        blob_version: input.ciphertext.blobVersion,
        aead_alg: input.ciphertext.aeadAlg,
        dek_id: input.ciphertext.dekId,
        status: input.status,
        updated_at: sql`now()`,
      })
      .where("id", "=", input.walletId)
      .where("user_id", "=", input.userId)
      .where("wallet_version", "=", input.expectedWalletVersion)
      .where("status", "=", "initializing")
      .returning("wallet_version")
      .executeTakeFirst()
    if (updated === undefined) return { kind: "conflict_or_not_found" }
    return { kind: "updated", walletVersion: updated.wallet_version }
  }

  private async compareAndSwapInTransaction(
    transaction: Transaction<Database>,
    input: {
      readonly userId: UserId
      readonly walletId: WalletId
      readonly expectedWalletVersion: number
      readonly ciphertext: WalletCiphertextUpdate
      readonly status: WalletStatus
    },
  ): Promise<WalletCasResult> {
    const ownsWalletVersion = await lockOwnedWalletAtVersion(transaction, input)
    if (!ownsWalletVersion) return { kind: "conflict_or_not_found" }

    const incompatibleKeyWrapping = await transaction
      .selectFrom("wallet_key_wrappings")
      .select("id")
      .where("user_id", "=", input.userId)
      .where("wallet_id", "=", input.walletId)
      .where("active", "=", true)
      .where((expression) =>
        expression.or([
          expression("wallet_version", "!=", input.expectedWalletVersion),
          expression("dek_id", "!=", input.ciphertext.dekId),
        ]),
      )
      .executeTakeFirst()
    const activeRecoveryWrapping = await transaction
      .selectFrom("wallet_recovery_wrappings")
      .select("id")
      .where("user_id", "=", input.userId)
      .where("wallet_id", "=", input.walletId)
      .where("active", "=", true)
      .executeTakeFirst()
    if (incompatibleKeyWrapping !== undefined || activeRecoveryWrapping !== undefined) {
      return { kind: "conflict_or_not_found" }
    }

    const updated = await transaction
      .updateTable("wallets")
      .set({
        wallet_version: sql<number>`wallet_version + 1`,
        encrypted_blob: input.ciphertext.encryptedBlob,
        encrypted_blob_nonce: input.ciphertext.encryptedBlobNonce,
        encrypted_blob_aad_hash: input.ciphertext.encryptedBlobAadHash,
        blob_version: input.ciphertext.blobVersion,
        aead_alg: input.ciphertext.aeadAlg,
        dek_id: input.ciphertext.dekId,
        status: input.status,
        updated_at: sql`now()`,
      })
      .where("id", "=", input.walletId)
      .where("user_id", "=", input.userId)
      .where("wallet_version", "=", input.expectedWalletVersion)
      .returning("wallet_version")
      .executeTakeFirst()
    if (updated === undefined) return { kind: "conflict_or_not_found" }

    await transaction
      .updateTable("wallet_key_wrappings")
      .set({ wallet_version: updated.wallet_version })
      .where("user_id", "=", input.userId)
      .where("wallet_id", "=", input.walletId)
      .where("wallet_version", "=", input.expectedWalletVersion)
      .where("dek_id", "=", input.ciphertext.dekId)
      .where("active", "=", true)
      .execute()
    return { kind: "updated", walletVersion: updated.wallet_version }
  }
}

function canStartTransaction(
  database: Kysely<Database> | Transaction<Database>,
): database is Kysely<Database> {
  return !database.isTransaction
}
