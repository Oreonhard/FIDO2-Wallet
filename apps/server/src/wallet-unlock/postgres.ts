import type { Kysely, Transaction } from "kysely"
import type { Database } from "../db/schema.ts"
import { PostgresWebAuthnChallengesRepository } from "../repositories/postgres-webauthn-challenges-repository.ts"
import type { Clock } from "../time.ts"
import { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import { PostgresWalletUnlockStore } from "./postgres-store.ts"
import type { WalletUnlockComponents, WalletUnlockTransactionBoundary } from "./repositories.ts"
import { WalletUnlockService } from "./service.ts"

export function createPostgresWalletUnlockService(options: {
  readonly database: Kysely<Database>
  readonly clock: Clock
  readonly rpConfig: RpConfig
}): WalletUnlockService {
  const challenges = challengeService(options.database, options.clock)
  return new WalletUnlockService({
    store: new PostgresWalletUnlockStore(options.database),
    challenges,
    assertionVerifier: new AssertionVerifier({ challenges, rpConfig: options.rpConfig }),
    rpConfig: options.rpConfig,
    transactionBoundary: new PostgresWalletUnlockTransactionBoundary(options),
  })
}

class PostgresWalletUnlockTransactionBoundary implements WalletUnlockTransactionBoundary {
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

  execute<T>(work: (components: WalletUnlockComponents) => Promise<T>): Promise<T> {
    return this.#database.transaction().execute((transaction) => {
      const challenges = challengeService(transaction, this.#clock)
      return work({
        store: new PostgresWalletUnlockStore(transaction),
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
