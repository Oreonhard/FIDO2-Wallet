import type { Kysely } from "kysely"
import type { Database } from "../db/schema.ts"
import { PostgresWebAuthnChallengesRepository } from "../repositories/postgres-webauthn-challenges-repository.ts"
import { WalletsRepository } from "../repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import { ChallengeService } from "../webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../webauthn/registration-verifier.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import type {
  WalletRegistrationComponents,
  WalletRegistrationTransactionBoundary,
} from "./repositories.ts"
import { WalletRegistrationService } from "./service.ts"

export function createPostgresWalletRegistrationService(options: {
  readonly database: Kysely<Database>
  readonly clock: Clock
  readonly rpConfig: RpConfig
}): WalletRegistrationService {
  const challenges = new ChallengeService({
    repository: new PostgresWebAuthnChallengesRepository(options.database, () =>
      options.clock.nowMs(),
    ),
    clock: options.clock,
  })
  return new WalletRegistrationService({
    wallets: new WalletsRepository(options.database),
    credentials: new WebAuthnCredentialsRepository(options.database),
    challenges,
    registrationVerifier: new RegistrationVerifier({ challenges, rpConfig: options.rpConfig }),
    rpConfig: options.rpConfig,
    transactionBoundary: new PostgresWalletRegistrationTransactionBoundary(options),
  })
}

class PostgresWalletRegistrationTransactionBoundary
  implements WalletRegistrationTransactionBoundary
{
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

  async execute<T>(work: (components: WalletRegistrationComponents) => Promise<T>): Promise<T> {
    return this.#database.transaction().execute((transaction) => {
      const challenges = new ChallengeService({
        repository: new PostgresWebAuthnChallengesRepository(transaction, () =>
          this.#clock.nowMs(),
        ),
        clock: this.#clock,
      })
      return work({
        wallets: new WalletsRepository(transaction),
        credentials: new WebAuthnCredentialsRepository(transaction),
        challenges,
        registrationVerifier: new RegistrationVerifier({ challenges, rpConfig: this.#rpConfig }),
      })
    })
  }
}
