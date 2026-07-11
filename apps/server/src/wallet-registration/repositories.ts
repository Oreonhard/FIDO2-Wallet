import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import type { StoredWallet } from "../repositories/wallets-repository.ts"
import type { SignCountReliability } from "../repositories/webauthn-credentials-repository.ts"
import type { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RegistrationVerifier } from "../webauthn/registration-verifier.ts"

export type RegisteredCredentialWrite = {
  readonly id: CredentialId
  readonly userId: UserId
  readonly webAuthnCredentialId: string
  readonly publicKeyCose: Uint8Array
  readonly signCount: number
  readonly signCountReliability: SignCountReliability
  readonly transports: readonly string[]
  readonly backupEligible: boolean
  readonly backupState: boolean
  readonly userVerifiedRequired: boolean
  readonly clientObservedPrfEnabled: boolean
  readonly prfSelfTestPassed: boolean
  readonly rpId: string
  readonly originAllowlistVersion: number
  readonly authenticatorAttachment?: string
  readonly deviceName?: string
}

export interface WalletRegistrationWalletsRepository {
  create(input: {
    readonly id: WalletId
    readonly userId: UserId
    readonly status: "initializing"
  }): Promise<boolean>
  findById(userId: UserId, walletId: WalletId): Promise<StoredWallet | undefined>
}

export interface WalletRegistrationCredentialsRepository {
  create(input: RegisteredCredentialWrite): Promise<boolean>
}

export type WalletRegistrationComponents = {
  readonly wallets: WalletRegistrationWalletsRepository
  readonly credentials: WalletRegistrationCredentialsRepository
  readonly challenges: ChallengeService
  readonly registrationVerifier: RegistrationVerifier
}

export interface WalletRegistrationTransactionBoundary {
  execute<T>(work: (components: WalletRegistrationComponents) => Promise<T>): Promise<T>
}
