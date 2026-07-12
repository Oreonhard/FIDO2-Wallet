import type { Kysely, Transaction } from "kysely"
import { DekIdSchema, type UserId, type WalletId } from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"
import { PostgresWebAuthnChallengesRepository } from "../repositories/postgres-webauthn-challenges-repository.ts"
import { WalletRecoveryWrappingsRepository } from "../repositories/wallet-recovery-wrappings-repository.ts"
import { WalletsRepository } from "../repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import type { WalletCompletionKeyWrappingWrite } from "../wallet-completion/repositories.ts"
import type { RegisteredCredentialWrite } from "../wallet-registration/repositories.ts"
import { ChallengeService } from "../webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../webauthn/registration-verifier.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import {
  type RecoveryStore,
  type RecoveryWalletMaterial,
  RecoveryWrappingService,
} from "./recovery-wrapping-service.ts"

const POSTGRES_UNIQUE_VIOLATION = "23505"

export function createPostgresRecoveryWrappingService(options: {
  readonly database: Kysely<Database>
  readonly clock: Clock
  readonly rpConfig: RpConfig
}): RecoveryWrappingService {
  const challenges = new ChallengeService({
    repository: new PostgresWebAuthnChallengesRepository(options.database, () =>
      options.clock.nowMs(),
    ),
    clock: options.clock,
  })
  return new RecoveryWrappingService({
    store: new PostgresRecoveryStore(options.database),
    challenges,
    registrationVerifier: new RegistrationVerifier({ challenges, rpConfig: options.rpConfig }),
    rpConfig: options.rpConfig,
  })
}

class PostgresRecoveryStore implements RecoveryStore {
  readonly #database: Kysely<Database>
  readonly #wallets: WalletsRepository
  readonly #recoveryWrappings: WalletRecoveryWrappingsRepository

  constructor(database: Kysely<Database>) {
    this.#database = database
    this.#wallets = new WalletsRepository(database)
    this.#recoveryWrappings = new WalletRecoveryWrappingsRepository(database)
  }

  async createRecoveryWrapping(
    input: Parameters<RecoveryStore["createRecoveryWrapping"]>[0],
  ): Promise<boolean> {
    try {
      return await this.#recoveryWrappings.create(input)
    } catch (error) {
      if (isPostgresUniqueViolation(error)) return false
      throw error
    }
  }

  async getRecoveryMaterial(
    userId: UserId,
    walletId: WalletId,
  ): Promise<RecoveryWalletMaterial | undefined> {
    const wallet = await this.#wallets.findById(userId, walletId)
    if (
      wallet === undefined ||
      wallet.status !== "active" ||
      wallet.encryptedBlob === null ||
      wallet.encryptedBlobNonce === null ||
      wallet.encryptedBlobAadHash === null ||
      wallet.blobVersion === null ||
      wallet.aeadAlg === null ||
      wallet.dekId === null
    ) {
      return undefined
    }
    return {
      walletId,
      walletVersion: wallet.walletVersion,
      blobVersion: wallet.blobVersion,
      dekId: wallet.dekId,
      aeadAlg: wallet.aeadAlg,
      encryptedWalletBlob: wallet.encryptedBlob,
      encryptedBlobNonce: wallet.encryptedBlobNonce,
      encryptedBlobAad: wallet.encryptedBlobAadHash,
      recoveryWrappings: await this.#recoveryWrappings.findActiveForWallet(userId, walletId),
    }
  }

  completeRecovery(input: {
    readonly credential: RegisteredCredentialWrite
    readonly keyWrapping: WalletCompletionKeyWrappingWrite
  }): Promise<boolean> {
    return this.#database
      .transaction()
      .execute((transaction) => completeRecoveryInTransaction(transaction, input))
  }
}

async function completeRecoveryInTransaction(
  transaction: Transaction<Database>,
  input: {
    readonly credential: RegisteredCredentialWrite
    readonly keyWrapping: WalletCompletionKeyWrappingWrite
  },
): Promise<boolean> {
  const wallet = await transaction
    .selectFrom("wallets")
    .select(["wallet_version", "status", "dek_id"])
    .where("id", "=", input.keyWrapping.walletId)
    .where("user_id", "=", input.credential.userId)
    .forUpdate()
    .executeTakeFirst()
  if (
    wallet === undefined ||
    wallet.status !== "active" ||
    wallet.wallet_version !== input.keyWrapping.walletVersion ||
    wallet.dek_id === null ||
    DekIdSchema.parse(wallet.dek_id) !== input.keyWrapping.dekId
  ) {
    return false
  }
  const credentialCreated = await new WebAuthnCredentialsRepository(transaction).create(
    input.credential,
  )
  if (!credentialCreated) return false
  const wrapping = await transaction
    .insertInto("wallet_key_wrappings")
    .values({
      id: input.keyWrapping.id,
      user_id: input.keyWrapping.userId,
      wallet_id: input.keyWrapping.walletId,
      wallet_version: input.keyWrapping.walletVersion,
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
    .onConflict((conflict) =>
      conflict.columns(["wallet_id", "credential_id", "dek_id", "wrapping_version"]).doNothing(),
    )
    .returning("id")
    .executeTakeFirst()
  return wrapping !== undefined
}

function isPostgresUniqueViolation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === POSTGRES_UNIQUE_VIOLATION
  )
}
