import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import type { StoredWallet, WalletCiphertextUpdate } from "../repositories/wallets-repository.ts"
import type { InMemoryWebAuthnChallengesRepository } from "../repositories/webauthn-challenges-repository.ts"
import type { StoredWebAuthnCredential } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import { ChallengeService } from "../webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../webauthn/registration-verifier.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import type {
  RegisteredCredentialWrite,
  WalletRegistrationComponents,
  WalletRegistrationCredentialsRepository,
  WalletRegistrationTransactionBoundary,
  WalletRegistrationWalletsRepository,
} from "./repositories.ts"

const WALLET_VERSION = 1

export type InMemoryWalletCompletionUpdateResult =
  | { readonly kind: "completed"; readonly walletVersion: number }
  | { readonly kind: "wallet_not_found" }
  | { readonly kind: "wallet_already_completed" }
  | { readonly kind: "conflict" }

export class InMemoryWalletRegistrationWalletsRepository
  implements WalletRegistrationWalletsRepository
{
  readonly #wallets = new Map<WalletId, StoredWallet>()

  async create(input: {
    readonly id: WalletId
    readonly userId: UserId
    readonly status: "initializing"
  }): Promise<boolean> {
    if (this.#wallets.has(input.id)) return false
    this.#wallets.set(input.id, {
      id: input.id,
      userId: input.userId,
      walletVersion: WALLET_VERSION,
      encryptedBlob: null,
      encryptedBlobNonce: null,
      encryptedBlobAadHash: null,
      blobVersion: null,
      aeadAlg: null,
      dekId: null,
      status: input.status,
    })
    return true
  }

  snapshotForTransaction(): ReadonlyMap<WalletId, StoredWallet> {
    return new Map(this.#wallets)
  }

  restoreForTransaction(snapshot: ReadonlyMap<WalletId, StoredWallet>): void {
    this.#wallets.clear()
    for (const [id, wallet] of snapshot) this.#wallets.set(id, wallet)
  }

  async findById(userId: UserId, walletId: WalletId): Promise<StoredWallet | undefined> {
    const wallet = this.#wallets.get(walletId)
    if (wallet === undefined || wallet.userId !== userId) return undefined
    return wallet
  }

  async completeInitial(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly expectedWalletVersion: number
    readonly ciphertext: WalletCiphertextUpdate
  }): Promise<InMemoryWalletCompletionUpdateResult> {
    const wallet = await this.findById(input.userId, input.walletId)
    if (wallet === undefined) return { kind: "wallet_not_found" }
    if (wallet.status !== "initializing") return { kind: "wallet_already_completed" }
    if (wallet.walletVersion !== input.expectedWalletVersion) return { kind: "conflict" }
    this.#wallets.set(input.walletId, {
      ...wallet,
      encryptedBlob: input.ciphertext.encryptedBlob,
      encryptedBlobNonce: input.ciphertext.encryptedBlobNonce,
      encryptedBlobAadHash: input.ciphertext.encryptedBlobAadHash,
      blobVersion: input.ciphertext.blobVersion,
      aeadAlg: input.ciphertext.aeadAlg,
      dekId: input.ciphertext.dekId,
      status: "active",
    })
    return { kind: "completed", walletVersion: wallet.walletVersion }
  }
}

export class InMemoryWalletRegistrationCredentialsRepository
  implements WalletRegistrationCredentialsRepository
{
  readonly #credentials = new Map<CredentialId, StoredWebAuthnCredential>()
  readonly #webauthnCredentialIds = new Set<string>()

  async create(input: RegisteredCredentialWrite): Promise<boolean> {
    if (
      this.#credentials.has(input.id) ||
      this.#webauthnCredentialIds.has(input.webAuthnCredentialId)
    ) {
      return false
    }
    this.#credentials.set(input.id, {
      id: input.id,
      userId: input.userId,
      webAuthnCredentialId: input.webAuthnCredentialId,
      publicKeyCose: input.publicKeyCose,
      signCount: input.signCount,
      signCountReliability: input.signCountReliability,
      transports: input.transports,
      backupEligible: input.backupEligible,
      backupState: input.backupState,
      clientObservedPrfEnabled: input.clientObservedPrfEnabled,
      prfSelfTestPassed: input.prfSelfTestPassed,
      revokedAt: null,
    })
    this.#webauthnCredentialIds.add(input.webAuthnCredentialId)
    return true
  }

  snapshotForTransaction(): {
    readonly credentials: ReadonlyMap<CredentialId, StoredWebAuthnCredential>
    readonly webauthnCredentialIds: ReadonlySet<string>
  } {
    return {
      credentials: new Map(this.#credentials),
      webauthnCredentialIds: new Set(this.#webauthnCredentialIds),
    }
  }

  restoreForTransaction(snapshot: {
    readonly credentials: ReadonlyMap<CredentialId, StoredWebAuthnCredential>
    readonly webauthnCredentialIds: ReadonlySet<string>
  }): void {
    this.#credentials.clear()
    for (const [id, credential] of snapshot.credentials) this.#credentials.set(id, credential)
    this.#webauthnCredentialIds.clear()
    for (const id of snapshot.webauthnCredentialIds) this.#webauthnCredentialIds.add(id)
  }

  async findById(
    userId: UserId,
    credentialId: CredentialId,
  ): Promise<StoredWebAuthnCredential | undefined> {
    const credential = this.#credentials.get(credentialId)
    if (credential === undefined || credential.userId !== userId) return undefined
    return credential
  }

  async listEligibleForPrfSelfTest(userId: UserId): Promise<readonly StoredWebAuthnCredential[]> {
    return [...this.#credentials.values()]
      .filter(
        (credential) =>
          credential.userId === userId &&
          credential.revokedAt === null &&
          credential.clientObservedPrfEnabled,
      )
      .sort((left, right) => left.id.localeCompare(right.id))
  }

  async updateSignCount(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: StoredWebAuthnCredential["signCountReliability"]
    readonly usedAt: Date
  }): Promise<boolean> {
    void input.usedAt
    const credential = await this.findById(input.userId, input.credentialId)
    if (
      credential === undefined ||
      credential.revokedAt !== null ||
      credential.signCount !== input.expectedSignCount
    ) {
      return false
    }
    this.#credentials.set(input.credentialId, {
      ...credential,
      signCount: input.nextSignCount,
      signCountReliability: input.reliability,
    })
    return true
  }

  async markPrfSelfTestPassed(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
  }): Promise<boolean> {
    const credential = await this.findById(input.userId, input.credentialId)
    if (credential === undefined || credential.revokedAt !== null) return false
    this.#credentials.set(input.credentialId, { ...credential, prfSelfTestPassed: true })
    return true
  }

  async revokeForLifecycle(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly revokedAt: Date
  }): Promise<boolean> {
    const credential = await this.findById(input.userId, input.credentialId)
    if (credential === undefined || credential.revokedAt !== null) return false
    this.#credentials.set(input.credentialId, { ...credential, revokedAt: input.revokedAt })
    return true
  }
}

export class InMemoryWalletRegistrationTransactionBoundary
  implements WalletRegistrationTransactionBoundary
{
  #tail: Promise<void> = Promise.resolve()
  readonly #wallets: InMemoryWalletRegistrationWalletsRepository
  readonly #credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly #challengeRepository: InMemoryWebAuthnChallengesRepository
  readonly #clock: Clock
  readonly #rpConfig: RpConfig

  constructor(options: {
    readonly wallets: InMemoryWalletRegistrationWalletsRepository
    readonly credentials: InMemoryWalletRegistrationCredentialsRepository
    readonly challengeRepository: InMemoryWebAuthnChallengesRepository
    readonly clock: Clock
    readonly rpConfig: RpConfig
  }) {
    this.#wallets = options.wallets
    this.#credentials = options.credentials
    this.#challengeRepository = options.challengeRepository
    this.#clock = options.clock
    this.#rpConfig = options.rpConfig
  }

  async execute<T>(work: (components: WalletRegistrationComponents) => Promise<T>): Promise<T> {
    let releaseNext: (() => void) | undefined
    const previous = this.#tail
    this.#tail = new Promise((resolve) => {
      releaseNext = resolve
    })
    await previous
    try {
      const wallets = this.#wallets.snapshotForTransaction()
      const credentials = this.#credentials.snapshotForTransaction()
      const challengesSnapshot = this.#challengeRepository.snapshotForTransaction()
      const challenges = new ChallengeService({
        repository: this.#challengeRepository,
        clock: this.#clock,
      })
      try {
        return await work({
          wallets: this.#wallets,
          credentials: this.#credentials,
          challenges,
          registrationVerifier: new RegistrationVerifier({ challenges, rpConfig: this.#rpConfig }),
        })
      } catch (error) {
        this.#wallets.restoreForTransaction(wallets)
        this.#credentials.restoreForTransaction(credentials)
        this.#challengeRepository.restoreForTransaction(challengesSnapshot)
        throw error
      }
    } finally {
      releaseNext?.()
    }
  }
}
