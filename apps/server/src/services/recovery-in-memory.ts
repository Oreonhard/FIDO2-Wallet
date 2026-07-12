import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import type { RecoveryWrappingWrite } from "../repositories/wallet-recovery-wrappings-repository.ts"
import type { InMemoryWalletKeyWrappings } from "../wallet-completion/in-memory.ts"
import type { WalletCompletionKeyWrappingWrite } from "../wallet-completion/repositories.ts"
import type {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationWalletsRepository,
} from "../wallet-registration/in-memory.ts"
import type { RegisteredCredentialWrite } from "../wallet-registration/repositories.ts"
import type { RecoveryStore, RecoveryWalletMaterial } from "./recovery-wrapping-service.ts"

export type InMemoryRecoveryWrappings = Map<string, RecoveryWrappingWrite>

export class InMemoryRecoveryStore implements RecoveryStore {
  readonly #wallets: InMemoryWalletRegistrationWalletsRepository
  readonly #credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly #keyWrappings: InMemoryWalletKeyWrappings
  readonly #recoveryWrappings: InMemoryRecoveryWrappings

  constructor(options: {
    readonly wallets: InMemoryWalletRegistrationWalletsRepository
    readonly credentials: InMemoryWalletRegistrationCredentialsRepository
    readonly keyWrappings: InMemoryWalletKeyWrappings
    readonly recoveryWrappings?: InMemoryRecoveryWrappings
  }) {
    this.#wallets = options.wallets
    this.#credentials = options.credentials
    this.#keyWrappings = options.keyWrappings
    this.#recoveryWrappings = options.recoveryWrappings ?? new Map()
  }

  async createRecoveryWrapping(input: RecoveryWrappingWrite): Promise<boolean> {
    const wallet = await this.#wallets.findById(input.userId, input.walletId)
    if (wallet === undefined || wallet.status !== "active") return false
    if (wallet.walletVersion !== input.walletVersion || wallet.dekId !== input.dekId) return false
    if (this.#recoveryWrappings.has(input.id)) return false
    this.#recoveryWrappings.set(input.id, input)
    return true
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
      recoveryWrappings: this.activeRecoveryWrappings(userId, walletId),
    }
  }

  async completeRecovery(input: {
    readonly credential: RegisteredCredentialWrite
    readonly keyWrapping: WalletCompletionKeyWrappingWrite
  }): Promise<boolean> {
    const material = await this.getRecoveryMaterial(
      input.credential.userId,
      input.keyWrapping.walletId,
    )
    if (material === undefined || material.walletVersion !== input.keyWrapping.walletVersion) {
      return false
    }
    const created = await this.#credentials.create(input.credential)
    if (!created || this.#keyWrappings.has(input.keyWrapping.id)) return false
    this.#keyWrappings.set(input.keyWrapping.id, input.keyWrapping)
    return true
  }

  persistedRecoveryJson(): string {
    return JSON.stringify([...this.#recoveryWrappings.values()])
  }

  activeRecoveryWrappings(userId: UserId, walletId: WalletId): readonly RecoveryWrappingWrite[] {
    return [...this.#recoveryWrappings.values()]
      .filter((wrapping) => wrapping.userId === userId && wrapping.walletId === walletId)
      .sort((left, right) => left.recoveryKeyId.localeCompare(right.recoveryKeyId))
  }

  hasCredential(userId: UserId, credentialId: CredentialId): Promise<boolean> {
    return this.#credentials
      .findById(userId, credentialId)
      .then((credential) => credential !== undefined)
  }
}
