import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import { CredentialIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas } from "../db/ids.ts"
import type { InMemoryWebAuthnChallengesRepository } from "../repositories/webauthn-challenges-repository.ts"
import type { SignCountReliability } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import type { InMemoryWalletKeyWrappings } from "../wallet-completion/in-memory.ts"
import type {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationWalletsRepository,
} from "../wallet-registration/in-memory.ts"
import { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import type {
  WalletUnlockComponents,
  WalletUnlockMaterial,
  WalletUnlockStore,
  WalletUnlockTransactionBoundary,
} from "./repositories.ts"
import { WalletUnlockService } from "./service.ts"

export class InMemoryWalletUnlockStore implements WalletUnlockStore {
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

  async listEligibleMaterials(
    userId: UserId,
    walletId: WalletId,
  ): Promise<readonly WalletUnlockMaterial[] | undefined> {
    const wallet = await this.#wallets.findById(userId, walletId)
    if (wallet === undefined || wallet.status !== "active") return undefined
    return this.activeMaterialsForWallet(userId, walletId)
  }

  async findMaterialForCredential(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly credentialId: CredentialId
  }): Promise<WalletUnlockMaterial | undefined> {
    const materials = await this.listEligibleMaterials(input.userId, input.walletId)
    return materials?.find((material) => material.credential.id === input.credentialId)
  }

  async hasRevokedCredentialForWallet(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly credentialId: CredentialId
  }): Promise<boolean> {
    const wallet = await this.#wallets.findById(input.userId, input.walletId)
    const credential = await this.#credentials.findById(input.userId, input.credentialId)
    if (wallet === undefined || credential?.revokedAt === null || credential === undefined) {
      return false
    }
    for (const wrapping of this.#keyWrappings.values()) {
      if (
        wrapping.userId === input.userId &&
        wrapping.walletId === input.walletId &&
        wrapping.credentialId === input.credentialId
      ) {
        return true
      }
    }
    return false
  }

  updateCredentialAfterUnlock(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: SignCountReliability
    readonly usedAt: Date
  }): Promise<boolean> {
    return this.#credentials.updateSignCount(input)
  }

  async revokeCredentialForTest(userId: UserId, credentialId: CredentialId): Promise<void> {
    const snapshot = this.#credentials.snapshotForTransaction()
    const credential = snapshot.credentials.get(credentialId)
    if (credential === undefined || credential.userId !== userId) return
    const credentials = new Map(snapshot.credentials)
    credentials.set(credentialId, { ...credential, revokedAt: new Date(0) })
    this.#credentials.restoreForTransaction({
      credentials,
      webauthnCredentialIds: snapshot.webauthnCredentialIds,
    })
  }

  async addLowerVersionWrappingForTest(userId: UserId, walletId: WalletId): Promise<CredentialId> {
    const current = [...this.#keyWrappings.values()].find(
      (wrapping) => wrapping.userId === userId && wrapping.walletId === walletId,
    )
    if (current === undefined) throw new TypeError("Expected current wrapping")
    const credentialId = CredentialIdSchema.parse("cred_lower_version")
    this.#keyWrappings.set("wrapping_lower_version", {
      ...current,
      id: DatabaseIdSchemas.keyWrapping.parse("wrapping_lower_version"),
      credentialId,
      walletVersion: current.walletVersion - 1,
    })
    return credentialId
  }

  snapshotForTransaction(): InMemoryWalletKeyWrappings {
    return new Map(this.#keyWrappings)
  }

  restoreForTransaction(snapshot: InMemoryWalletKeyWrappings): void {
    this.#keyWrappings.clear()
    for (const [id, wrapping] of snapshot) this.#keyWrappings.set(id, wrapping)
  }

  private async activeMaterialsForWallet(
    userId: UserId,
    walletId: WalletId,
  ): Promise<readonly WalletUnlockMaterial[]> {
    const wallet = await this.#wallets.findById(userId, walletId)
    if (
      wallet === undefined ||
      wallet.encryptedBlob === null ||
      wallet.encryptedBlobNonce === null ||
      wallet.encryptedBlobAadHash === null ||
      wallet.blobVersion === null ||
      wallet.aeadAlg === null ||
      wallet.dekId === null
    ) {
      return []
    }
    const materials: WalletUnlockMaterial[] = []
    for (const wrapping of this.#keyWrappings.values()) {
      const credential = await this.#credentials.findById(userId, wrapping.credentialId)
      if (
        wrapping.userId !== userId ||
        wrapping.walletId !== walletId ||
        wrapping.walletVersion !== wallet.walletVersion ||
        credential === undefined ||
        credential.revokedAt !== null ||
        !credential.clientObservedPrfEnabled ||
        !credential.prfSelfTestPassed
      ) {
        continue
      }
      materials.push({
        walletId,
        walletVersion: wallet.walletVersion,
        ciphertext: {
          encryptedWalletBlob: wallet.encryptedBlob,
          encryptedBlobNonce: wallet.encryptedBlobNonce,
          encryptedBlobAad: wallet.encryptedBlobAadHash,
          blobVersion: wallet.blobVersion,
          aeadAlg: wallet.aeadAlg,
          dekId: wallet.dekId,
        },
        credential,
        keyWrapping: {
          credentialId: wrapping.credentialId,
          prfInput: wrapping.prfInput,
          kdfAlg: wrapping.kdfAlg,
          kdfInfo: wrapping.kdfInfo,
          wrappingAlg: wrapping.wrappingAlg,
          wrappingVersion: wrapping.wrappingVersion,
          wrappedDEK: wrapping.wrappedDek,
          wrappedDEKNonce: wrapping.wrappedDekNonce,
          wrappedDEKAad: wrapping.wrappedDekAadHash,
        },
      })
    }
    return materials.sort((left, right) => left.credential.id.localeCompare(right.credential.id))
  }
}

export class InMemoryWalletUnlockTransactionBoundary implements WalletUnlockTransactionBoundary {
  #tail: Promise<void> = Promise.resolve()
  readonly #store: InMemoryWalletUnlockStore
  readonly #challengeRepository: InMemoryWebAuthnChallengesRepository
  readonly #clock: Clock
  readonly #rpConfig: RpConfig

  constructor(options: {
    readonly store: InMemoryWalletUnlockStore
    readonly challengeRepository: InMemoryWebAuthnChallengesRepository
    readonly clock: Clock
    readonly rpConfig: RpConfig
  }) {
    this.#store = options.store
    this.#challengeRepository = options.challengeRepository
    this.#clock = options.clock
    this.#rpConfig = options.rpConfig
  }

  async execute<T>(work: (components: WalletUnlockComponents) => Promise<T>): Promise<T> {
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

export function createInMemoryWalletUnlockService(options: {
  readonly wallets: InMemoryWalletRegistrationWalletsRepository
  readonly credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly challengeRepository: InMemoryWebAuthnChallengesRepository
  readonly keyWrappings: InMemoryWalletKeyWrappings
  readonly clock: Clock
  readonly rpConfig: RpConfig
}): WalletUnlockService {
  const challenges = new ChallengeService({
    repository: options.challengeRepository,
    clock: options.clock,
  })
  const store = new InMemoryWalletUnlockStore(options)
  return new WalletUnlockService({
    store,
    challenges,
    assertionVerifier: new AssertionVerifier({ challenges, rpConfig: options.rpConfig }),
    rpConfig: options.rpConfig,
    transactionBoundary: new InMemoryWalletUnlockTransactionBoundary({
      store,
      challengeRepository: options.challengeRepository,
      clock: options.clock,
      rpConfig: options.rpConfig,
    }),
  })
}
