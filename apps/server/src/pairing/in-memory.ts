import type {
  CredentialId,
  PairingId,
  UserId,
  WalletId,
} from "../../../../packages/protocol/src/ids.ts"
import type { StoredWallet } from "../repositories/wallets-repository.ts"
import { InMemoryWebAuthnChallengesRepository } from "../repositories/webauthn-challenges-repository.ts"
import type { StoredWebAuthnCredential } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import type {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationWalletsRepository,
} from "../wallet-registration/in-memory.ts"
import { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import { ChallengeService } from "../webauthn/challenge-service.ts"
import { createRpConfig, type RpConfig } from "../webauthn/rp-config.ts"
import {
  PairingService,
  type PairingStore,
  type StoredPairingKeyWrapping,
  type StoredPairingSession,
} from "./service.ts"

export type InMemoryPairingSnapshot = {
  readonly sessions: readonly StoredPairingSession[]
  readonly keyWrappings: readonly StoredPairingKeyWrapping[]
}

export type InMemoryPairingService = PairingService & {
  readonly snapshot: () => InMemoryPairingSnapshot
}

class InMemoryPairingStore implements PairingStore {
  readonly #wallets: InMemoryWalletRegistrationWalletsRepository
  readonly #credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly #sessions = new Map<PairingId, StoredPairingSession>()
  readonly #keyWrappings = new Map<CredentialId, StoredPairingKeyWrapping>()

  constructor(options: {
    readonly wallets: InMemoryWalletRegistrationWalletsRepository
    readonly credentials: InMemoryWalletRegistrationCredentialsRepository
  }) {
    this.#wallets = options.wallets
    this.#credentials = options.credentials
  }

  async findWallet(userId: UserId, walletId: WalletId): Promise<StoredWallet | undefined> {
    return this.#wallets.findById(userId, walletId)
  }

  async findCredential(
    userId: UserId,
    credentialId: CredentialId,
  ): Promise<StoredWebAuthnCredential | undefined> {
    return this.#credentials.findById(userId, credentialId)
  }

  async updateCredentialAfterAssertion(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: StoredWebAuthnCredential["signCountReliability"]
    readonly usedAt: Date
  }): Promise<boolean> {
    return this.#credentials.updateSignCount(input)
  }

  async insertSession(session: StoredPairingSession): Promise<boolean> {
    if (this.#sessions.has(session.id)) return false
    this.#sessions.set(session.id, session)
    return true
  }

  async findSession(
    userId: UserId,
    pairingId: PairingId,
  ): Promise<StoredPairingSession | undefined> {
    const session = this.#sessions.get(pairingId)
    if (session === undefined || session.userId !== userId) return undefined
    return session
  }

  async saveSession(session: StoredPairingSession): Promise<boolean> {
    const current = this.#sessions.get(session.id)
    if (current === undefined) return false
    switch (session.status) {
      case "created":
        if (current.status !== "created") return false
        break
      case "joined":
        if (current.status !== "created") return false
        break
      case "approved":
        if (current.status !== "joined") return false
        break
      case "dek_transferred":
        if (current.status !== "approved") return false
        break
      case "completed":
        if (current.status !== "dek_transferred") return false
        break
      default:
        return assertNever(session.status)
    }
    this.#sessions.set(session.id, session)
    return true
  }

  async completeSession(input: {
    readonly session: StoredPairingSession
    readonly keyWrapping: StoredPairingKeyWrapping
  }): Promise<boolean> {
    if (this.#keyWrappings.has(input.keyWrapping.credentialId)) return false
    const saved = await this.saveSession(input.session)
    if (!saved) return false
    this.#keyWrappings.set(input.keyWrapping.credentialId, input.keyWrapping)
    return true
  }

  snapshot(): InMemoryPairingSnapshot {
    return {
      sessions: [...this.#sessions.values()],
      keyWrappings: [...this.#keyWrappings.values()],
    }
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected in-memory pairing state: ${JSON.stringify(value)}`)
}

export function createInMemoryPairingService(options: {
  readonly wallets: InMemoryWalletRegistrationWalletsRepository
  readonly credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly challengeRepository?: InMemoryWebAuthnChallengesRepository
  readonly clock: Clock
  readonly rpConfig?: RpConfig
}): InMemoryPairingService {
  const store = new InMemoryPairingStore(options)
  const challenges = new ChallengeService({
    repository: options.challengeRepository ?? new InMemoryWebAuthnChallengesRepository(),
    clock: options.clock,
  })
  const rpConfig =
    options.rpConfig ??
    createRpConfig({
      rpName: "PRF Wallet",
      rpIds: ["wallet.example.test"],
      origins: ["https://wallet.example.test"],
    })
  return Object.assign(
    new PairingService({
      store,
      clock: options.clock,
      assertionVerifier: new AssertionVerifier({ challenges, rpConfig }),
      rpConfig,
    }),
    {
      snapshot: () => store.snapshot(),
    },
  )
}
