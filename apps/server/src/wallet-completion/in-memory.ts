import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import type { StoredWallet } from "../repositories/wallets-repository.ts"
import type { InMemoryWebAuthnChallengesRepository } from "../repositories/webauthn-challenges-repository.ts"
import type { StoredWebAuthnCredential } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import type {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationWalletsRepository,
} from "../wallet-registration/in-memory.ts"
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

export type InMemoryWalletKeyWrappings = Map<string, WalletCompletionKeyWrappingWrite>

export class InMemoryWalletCompletionStore implements WalletCompletionStore {
  readonly #wallets: InMemoryWalletRegistrationWalletsRepository
  readonly #credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly #keyWrappings: InMemoryWalletKeyWrappings

  constructor(options: {
    readonly wallets: InMemoryWalletRegistrationWalletsRepository
    readonly credentials: InMemoryWalletRegistrationCredentialsRepository
    readonly keyWrappings?: InMemoryWalletKeyWrappings
  }) {
    this.#wallets = options.wallets
    this.#credentials = options.credentials
    this.#keyWrappings = options.keyWrappings ?? new Map()
  }

  async findWallet(userId: UserId, walletId: WalletId): Promise<StoredWallet | undefined> {
    return this.#wallets.findById(userId, walletId)
  }

  async listEligibleCredentials(userId: UserId): Promise<readonly StoredWebAuthnCredential[]> {
    return this.#credentials.listEligibleForPrfSelfTest(userId)
  }

  async findCredential(
    userId: UserId,
    credentialId: CredentialId,
  ): Promise<StoredWebAuthnCredential | undefined> {
    return this.#credentials.findById(userId, credentialId)
  }

  async updateCredentialAfterSelfTest(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: StoredWebAuthnCredential["signCountReliability"]
    readonly usedAt: Date
  }): Promise<boolean> {
    const signCountUpdated = await this.#credentials.updateSignCount(input)
    if (!signCountUpdated) return false
    return this.#credentials.markPrfSelfTestPassed(input)
  }

  async completeWallet(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly expectedWalletVersion: number
    readonly ciphertext: Parameters<
      InMemoryWalletRegistrationWalletsRepository["completeInitial"]
    >[0]["ciphertext"]
    readonly keyWrapping: WalletCompletionKeyWrappingWrite
  }): Promise<WalletCompletionResult> {
    const credential = await this.findCredential(input.userId, input.keyWrapping.credentialId)
    if (credential === undefined || !credential.prfSelfTestPassed) {
      return { kind: "credential_not_verified" }
    }
    if (this.#keyWrappings.has(input.keyWrapping.id)) return { kind: "conflict" }
    const result = await this.#wallets.completeInitial(input)
    switch (result.kind) {
      case "completed":
        this.#keyWrappings.set(input.keyWrapping.id, {
          ...input.keyWrapping,
          walletVersion: result.walletVersion,
        })
        return result
      case "wallet_not_found":
      case "wallet_already_completed":
      case "conflict":
        return result
      default:
        return assertNever(result)
    }
  }

  snapshotForTransaction(): ReadonlyMap<string, WalletCompletionKeyWrappingWrite> {
    return new Map(this.#keyWrappings)
  }

  restoreForTransaction(snapshot: ReadonlyMap<string, WalletCompletionKeyWrappingWrite>): void {
    this.#keyWrappings.clear()
    for (const [id, wrapping] of snapshot) this.#keyWrappings.set(id, wrapping)
  }
}

export class InMemoryWalletCompletionTransactionBoundary
  implements WalletCompletionTransactionBoundary
{
  #tail: Promise<void> = Promise.resolve()
  readonly #store: InMemoryWalletCompletionStore
  readonly #challengeRepository: InMemoryWebAuthnChallengesRepository
  readonly #clock: Clock
  readonly #rpConfig: RpConfig

  constructor(options: {
    readonly store: InMemoryWalletCompletionStore
    readonly challengeRepository: InMemoryWebAuthnChallengesRepository
    readonly clock: Clock
    readonly rpConfig: RpConfig
  }) {
    this.#store = options.store
    this.#challengeRepository = options.challengeRepository
    this.#clock = options.clock
    this.#rpConfig = options.rpConfig
  }

  async execute<T>(work: (components: WalletCompletionComponents) => Promise<T>): Promise<T> {
    let releaseNext: (() => void) | undefined
    const previous = this.#tail
    this.#tail = new Promise((resolve) => {
      releaseNext = resolve
    })
    await previous
    const keyWrappings = this.#store.snapshotForTransaction()
    const challengesSnapshot = this.#challengeRepository.snapshotForTransaction()
    try {
      const challenges = new ChallengeService({
        repository: this.#challengeRepository,
        clock: this.#clock,
      })
      return await work({
        store: this.#store,
        challenges,
        assertionVerifier: new AssertionVerifier({ challenges, rpConfig: this.#rpConfig }),
      })
    } catch (error) {
      this.#store.restoreForTransaction(keyWrappings)
      this.#challengeRepository.restoreForTransaction(challengesSnapshot)
      throw error
    } finally {
      releaseNext?.()
    }
  }
}

export function createInMemoryWalletCompletionService(options: {
  readonly wallets: InMemoryWalletRegistrationWalletsRepository
  readonly credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly challengeRepository: InMemoryWebAuthnChallengesRepository
  readonly keyWrappings?: InMemoryWalletKeyWrappings
  readonly clock: Clock
  readonly rpConfig: RpConfig
}): WalletCompletionService {
  const challenges = new ChallengeService({
    repository: options.challengeRepository,
    clock: options.clock,
  })
  const store = new InMemoryWalletCompletionStore(options)
  return new WalletCompletionService({
    store,
    challenges,
    assertionVerifier: new AssertionVerifier({ challenges, rpConfig: options.rpConfig }),
    rpConfig: options.rpConfig,
    transactionBoundary: new InMemoryWalletCompletionTransactionBoundary({
      store,
      challengeRepository: options.challengeRepository,
      clock: options.clock,
      rpConfig: options.rpConfig,
    }),
  })
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected in-memory completion state: ${JSON.stringify(value)}`)
}
