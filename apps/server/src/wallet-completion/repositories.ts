import type {
  CredentialId,
  DekId,
  UserId,
  WalletId,
  WrappingVersion,
} from "../../../../packages/protocol/src/ids.ts"
import type { KeyWrappingId } from "../db/ids.ts"
import type { StoredWallet, WalletCiphertextUpdate } from "../repositories/wallets-repository.ts"
import type {
  SignCountReliability,
  StoredWebAuthnCredential,
} from "../repositories/webauthn-credentials-repository.ts"
import type { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import type { ChallengeService } from "../webauthn/challenge-service.ts"

export type WalletCompletionKeyWrappingWrite = {
  readonly id: KeyWrappingId
  readonly userId: UserId
  readonly walletId: WalletId
  readonly walletVersion: number
  readonly credentialId: CredentialId
  readonly dekId: DekId
  readonly prfInput: string
  readonly prfInputHash: string
  readonly kdfAlg: "HKDF-SHA256"
  readonly kdfInfo: string
  readonly kdfInfoHash: string
  readonly wrappingAlg: "AES-GCM-256"
  readonly wrappingVersion: WrappingVersion
  readonly wrappedDek: string
  readonly wrappedDekNonce: string
  readonly wrappedDekAadHash: string
}

export type WalletCompletionResult =
  | { readonly kind: "completed"; readonly walletVersion: number }
  | { readonly kind: "wallet_not_found" }
  | { readonly kind: "wallet_already_completed" }
  | { readonly kind: "credential_not_verified" }
  | { readonly kind: "conflict" }

export interface WalletCompletionStore {
  findWallet(userId: UserId, walletId: WalletId): Promise<StoredWallet | undefined>
  listEligibleCredentials(userId: UserId): Promise<readonly StoredWebAuthnCredential[]>
  findCredential(
    userId: UserId,
    credentialId: CredentialId,
  ): Promise<StoredWebAuthnCredential | undefined>
  updateCredentialAfterSelfTest(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: SignCountReliability
    readonly usedAt: Date
  }): Promise<boolean>
  completeWallet(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly expectedWalletVersion: number
    readonly ciphertext: WalletCiphertextUpdate
    readonly keyWrapping: WalletCompletionKeyWrappingWrite
  }): Promise<WalletCompletionResult>
}

export type WalletCompletionComponents = {
  readonly store: WalletCompletionStore
  readonly challenges: ChallengeService
  readonly assertionVerifier: AssertionVerifier
}

export interface WalletCompletionTransactionBoundary {
  execute<T>(work: (components: WalletCompletionComponents) => Promise<T>): Promise<T>
}
