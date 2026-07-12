import type { Kysely, Transaction } from "kysely"
import {
  type CredentialRevokeRequest,
  type CredentialRevokeResponse,
  CredentialRevokeResponseSchema,
  RevocationLimitationSchema,
} from "../../../../packages/protocol/src/future-schemas.ts"
import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"
import type { Clock } from "../time.ts"
import type { InMemoryWalletKeyWrappings } from "../wallet-completion/in-memory.ts"
import type {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationWalletsRepository,
} from "../wallet-registration/in-memory.ts"

export type CredentialRevokeErrorCode =
  | "wallet_not_found"
  | "credential_not_active"
  | "credential_revoke_conflict"

export class CredentialRevokeError extends Error {
  readonly name = "CredentialRevokeError"
  readonly code: CredentialRevokeErrorCode

  constructor(code: CredentialRevokeErrorCode) {
    super(code)
    this.code = code
  }
}

export interface CredentialRevokeStore {
  revoke(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly credentialId: CredentialId
    readonly reason: CredentialRevokeRequest["reason"]
    readonly expectedWalletVersion: number
    readonly revokedAt: Date
  }): Promise<"revoked" | "wallet_not_found" | "credential_not_active" | "conflict">
}

export class CredentialRevokeService {
  readonly #store: CredentialRevokeStore
  readonly #clock: Clock

  constructor(options: { readonly store: CredentialRevokeStore; readonly clock: Clock }) {
    this.#store = options.store
    this.#clock = options.clock
  }

  async revoke(
    userId: UserId,
    walletId: WalletId,
    credentialId: CredentialId,
    request: CredentialRevokeRequest,
  ): Promise<CredentialRevokeResponse> {
    const result = await this.#store.revoke({
      userId,
      walletId,
      credentialId,
      reason: request.reason,
      expectedWalletVersion: request.expectedWalletVersion,
      revokedAt: new Date(this.#clock.nowMs()),
    })
    switch (result) {
      case "revoked":
        return CredentialRevokeResponseSchema.parse({
          revoked: true,
          credentialId,
          rotationRecommended: true,
          revocationLimitation: RevocationLimitationSchema.value,
        })
      case "wallet_not_found":
        throw new CredentialRevokeError("wallet_not_found")
      case "credential_not_active":
        throw new CredentialRevokeError("credential_not_active")
      case "conflict":
        throw new CredentialRevokeError("credential_revoke_conflict")
      default:
        return assertNever(result)
    }
  }
}

export function createPostgresCredentialRevokeService(options: {
  readonly database: Kysely<Database>
  readonly clock: Clock
}): CredentialRevokeService {
  return new CredentialRevokeService({
    store: new PostgresCredentialRevokeStore(options.database),
    clock: options.clock,
  })
}

export class PostgresCredentialRevokeStore implements CredentialRevokeStore {
  readonly #database: Kysely<Database>

  constructor(database: Kysely<Database>) {
    this.#database = database
  }

  revoke(input: Parameters<CredentialRevokeStore["revoke"]>[0]) {
    return this.#database
      .transaction()
      .execute((transaction) => revokeInTransaction(transaction, input))
  }
}

export class InMemoryCredentialRevokeStore implements CredentialRevokeStore {
  readonly #wallets: InMemoryWalletRegistrationWalletsRepository
  readonly #credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly #keyWrappings: InMemoryWalletKeyWrappings

  constructor(options: {
    readonly wallets: InMemoryWalletRegistrationWalletsRepository
    readonly credentials: InMemoryWalletRegistrationCredentialsRepository
    readonly keyWrappings: InMemoryWalletKeyWrappings
  }) {
    this.#wallets = options.wallets
    this.#credentials = options.credentials
    this.#keyWrappings = options.keyWrappings
  }

  async revoke(input: Parameters<CredentialRevokeStore["revoke"]>[0]) {
    const wallet = await this.#wallets.findById(input.userId, input.walletId)
    if (wallet === undefined || wallet.status !== "active") return "wallet_not_found"
    if (wallet.walletVersion !== input.expectedWalletVersion) return "conflict"
    const credential = await this.#credentials.findById(input.userId, input.credentialId)
    if (credential === undefined || credential.revokedAt !== null) return "credential_not_active"
    const active = [...this.#keyWrappings.values()].some(
      (wrapping) =>
        wrapping.userId === input.userId &&
        wrapping.walletId === input.walletId &&
        wrapping.credentialId === input.credentialId &&
        wrapping.walletVersion === wallet.walletVersion,
    )
    if (!active) return "credential_not_active"
    await this.#credentials.revokeForLifecycle(input)
    return "revoked"
  }
}

export function createInMemoryCredentialRevokeService(options: {
  readonly wallets: InMemoryWalletRegistrationWalletsRepository
  readonly credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly keyWrappings: InMemoryWalletKeyWrappings
  readonly clock: Clock
}): CredentialRevokeService {
  return new CredentialRevokeService({
    store: new InMemoryCredentialRevokeStore(options),
    clock: options.clock,
  })
}

async function revokeInTransaction(
  transaction: Transaction<Database>,
  input: Parameters<CredentialRevokeStore["revoke"]>[0],
): Promise<Awaited<ReturnType<CredentialRevokeStore["revoke"]>>> {
  const wallet = await transaction
    .selectFrom("wallets")
    .select("wallet_version")
    .where("id", "=", input.walletId)
    .where("user_id", "=", input.userId)
    .where("status", "=", "active")
    .forUpdate()
    .executeTakeFirst()
  if (wallet === undefined) return "wallet_not_found"
  if (wallet.wallet_version !== input.expectedWalletVersion) return "conflict"

  const activeWrapping = await transaction
    .selectFrom("wallet_key_wrappings")
    .select("id")
    .where("user_id", "=", input.userId)
    .where("wallet_id", "=", input.walletId)
    .where("credential_id", "=", input.credentialId)
    .where("wallet_version", "=", input.expectedWalletVersion)
    .where("active", "=", true)
    .where("revoked_at", "is", null)
    .executeTakeFirst()
  if (activeWrapping === undefined) return "credential_not_active"

  const updated = await transaction
    .updateTable("webauthn_credentials")
    .set({ revoked_at: input.revokedAt, revoke_reason: input.reason })
    .where("id", "=", input.credentialId)
    .where("user_id", "=", input.userId)
    .where("revoked_at", "is", null)
    .returning("id")
    .executeTakeFirst()
  return updated === undefined ? "credential_not_active" : "revoked"
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected credential revoke state: ${JSON.stringify(value)}`)
}
