import type { Kysely, Transaction } from "kysely"
import { sql } from "kysely"
import type { Database } from "../db/schema.ts"
import { PostgresWebAuthnChallengesRepository } from "../repositories/postgres-webauthn-challenges-repository.ts"
import type { WalletCiphertextUpdate } from "../repositories/wallets-repository.ts"
import { WalletsRepository } from "../repositories/wallets-repository.ts"
import {
  type SignCountReliability,
  WebAuthnCredentialsRepository,
} from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import type {
  WalletCompletionComponents,
  WalletCompletionKeyWrappingWrite,
  WalletCompletionResult,
  WalletCompletionStore,
  WalletCompletionTransactionBoundary,
} from "./repositories.ts"
import { WalletCompletionService } from "./service.ts"

const POSTGRES_UNIQUE_VIOLATION = "23505"

export function createPostgresWalletCompletionService(options: {
  readonly database: Kysely<Database>
  readonly clock: Clock
  readonly rpConfig: RpConfig
}): WalletCompletionService {
  const challenges = challengeService(options.database, options.clock)
  return new WalletCompletionService({
    store: new PostgresWalletCompletionStore(options.database),
    challenges,
    assertionVerifier: new AssertionVerifier({ challenges, rpConfig: options.rpConfig }),
    rpConfig: options.rpConfig,
    transactionBoundary: new PostgresWalletCompletionTransactionBoundary(options),
  })
}

class PostgresWalletCompletionStore implements WalletCompletionStore {
  readonly #database: Kysely<Database> | Transaction<Database>
  readonly #wallets: WalletsRepository
  readonly #credentials: WebAuthnCredentialsRepository

  constructor(database: Kysely<Database> | Transaction<Database>) {
    this.#database = database
    this.#wallets = new WalletsRepository(database)
    this.#credentials = new WebAuthnCredentialsRepository(database)
  }

  findWallet: WalletCompletionStore["findWallet"] = (userId, walletId) =>
    this.#wallets.findById(userId, walletId)

  listEligibleCredentials: WalletCompletionStore["listEligibleCredentials"] = (userId) =>
    this.#credentials.listEligibleForPrfSelfTest(userId)

  findCredential: WalletCompletionStore["findCredential"] = (userId, credentialId) =>
    this.#credentials.findById(userId, credentialId)

  updateCredentialAfterSelfTest(input: {
    readonly userId: Parameters<WalletCompletionStore["updateCredentialAfterSelfTest"]>[0]["userId"]
    readonly credentialId: Parameters<
      WalletCompletionStore["updateCredentialAfterSelfTest"]
    >[0]["credentialId"]
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: SignCountReliability
    readonly usedAt: Date
  }): Promise<boolean> {
    return this.#credentials
      .updateSignCount(input)
      .then((updated) => (updated ? this.#credentials.markPrfSelfTestPassed(input) : false))
  }

  async completeWallet(input: {
    readonly userId: Parameters<WalletCompletionStore["completeWallet"]>[0]["userId"]
    readonly walletId: Parameters<WalletCompletionStore["completeWallet"]>[0]["walletId"]
    readonly expectedWalletVersion: number
    readonly ciphertext: WalletCiphertextUpdate
    readonly keyWrapping: WalletCompletionKeyWrappingWrite
  }): Promise<WalletCompletionResult> {
    const wallet = await this.#database
      .selectFrom("wallets")
      .select(["status", "wallet_version"])
      .where("id", "=", input.walletId)
      .where("user_id", "=", input.userId)
      .forUpdate()
      .executeTakeFirst()
    if (wallet === undefined) return { kind: "wallet_not_found" }
    if (wallet.status !== "initializing") return { kind: "wallet_already_completed" }
    if (wallet.wallet_version !== input.expectedWalletVersion) return { kind: "conflict" }

    const credential = await this.#credentials.findById(
      input.userId,
      input.keyWrapping.credentialId,
    )
    if (credential === undefined || !credential.prfSelfTestPassed) {
      return { kind: "credential_not_verified" }
    }

    const updated = await this.#database
      .updateTable("wallets")
      .set({
        wallet_version: sql<number>`wallet_version + 1`,
        encrypted_blob: input.ciphertext.encryptedBlob,
        encrypted_blob_nonce: input.ciphertext.encryptedBlobNonce,
        encrypted_blob_aad_hash: input.ciphertext.encryptedBlobAadHash,
        blob_version: input.ciphertext.blobVersion,
        aead_alg: input.ciphertext.aeadAlg,
        dek_id: input.ciphertext.dekId,
        status: "active",
        updated_at: sql`now()`,
      })
      .where("id", "=", input.walletId)
      .where("user_id", "=", input.userId)
      .where("wallet_version", "=", input.expectedWalletVersion)
      .where("status", "=", "initializing")
      .returning("wallet_version")
      .executeTakeFirst()
    if (updated === undefined) return { kind: "conflict" }

    try {
      await this.#database
        .insertInto("wallet_key_wrappings")
        .values({
          id: input.keyWrapping.id,
          user_id: input.userId,
          wallet_id: input.walletId,
          wallet_version: updated.wallet_version,
          credential_id: input.keyWrapping.credentialId,
          dek_id: input.keyWrapping.dekId,
          prf_input: input.keyWrapping.prfInput,
          prf_input_hash: input.keyWrapping.prfInputHash,
          kdf_alg: input.keyWrapping.kdfAlg,
          kdf_info: input.keyWrapping.kdfInfo,
          kdf_info_hash: input.keyWrapping.kdfInfoHash,
          wrapping_alg: input.keyWrapping.wrappingAlg,
          wrapping_version: input.keyWrapping.wrappingVersion,
          wrapped_dek: input.keyWrapping.wrappedDek,
          wrapped_dek_nonce: input.keyWrapping.wrappedDekNonce,
          wrapped_dek_aad_hash: input.keyWrapping.wrappedDekAadHash,
          active: true,
          revoked_at: null,
        })
        .execute()
    } catch (error) {
      if (isPostgresUniqueViolation(error)) return { kind: "conflict" }
      throw error
    }
    return { kind: "completed", walletVersion: updated.wallet_version }
  }
}

class PostgresWalletCompletionTransactionBoundary implements WalletCompletionTransactionBoundary {
  readonly #database: Kysely<Database>
  readonly #clock: Clock
  readonly #rpConfig: RpConfig

  constructor(options: {
    readonly database: Kysely<Database>
    readonly clock: Clock
    readonly rpConfig: RpConfig
  }) {
    this.#database = options.database
    this.#clock = options.clock
    this.#rpConfig = options.rpConfig
  }

  execute<T>(work: (components: WalletCompletionComponents) => Promise<T>): Promise<T> {
    return this.#database.transaction().execute((transaction) => {
      const challenges = challengeService(transaction, this.#clock)
      return work({
        store: new PostgresWalletCompletionStore(transaction),
        challenges,
        assertionVerifier: new AssertionVerifier({ challenges, rpConfig: this.#rpConfig }),
      })
    })
  }
}

function challengeService(
  database: Kysely<Database> | Transaction<Database>,
  clock: Clock,
): ChallengeService {
  return new ChallengeService({
    repository: new PostgresWebAuthnChallengesRepository(database, () => clock.nowMs()),
    clock,
  })
}

function isPostgresUniqueViolation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === POSTGRES_UNIQUE_VIOLATION
  )
}
