import type {
  CredentialId,
  DekId,
  UserId,
  WalletId,
  WrappingVersion,
} from "../../../../packages/protocol/src/ids.ts"
import type {
  SignCountReliability,
  StoredWebAuthnCredential,
} from "../repositories/webauthn-credentials-repository.ts"
import type { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import type { ChallengeService } from "../webauthn/challenge-service.ts"

export type WalletUnlockCiphertext = {
  readonly encryptedWalletBlob: string
  readonly encryptedBlobNonce: string
  readonly encryptedBlobAad: string
  readonly blobVersion: number
  readonly aeadAlg: "AES-GCM-256"
  readonly dekId: DekId
}

export type WalletUnlockKeyWrapping = {
  readonly credentialId: CredentialId
  readonly prfInput: string
  readonly kdfAlg: "HKDF-SHA256"
  readonly kdfInfo: string
  readonly wrappingAlg: "AES-GCM-256"
  readonly wrappingVersion: WrappingVersion
  readonly wrappedDEK: string
  readonly wrappedDEKNonce: string
  readonly wrappedDEKAad: string
}

export type WalletUnlockMaterial = {
  readonly walletId: WalletId
  readonly walletVersion: number
  readonly ciphertext: WalletUnlockCiphertext
  readonly credential: StoredWebAuthnCredential
  readonly keyWrapping: WalletUnlockKeyWrapping
}

export interface WalletUnlockStore {
  listEligibleMaterials(
    userId: UserId,
    walletId: WalletId,
  ): Promise<readonly WalletUnlockMaterial[] | undefined>
  findMaterialForCredential(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly credentialId: CredentialId
  }): Promise<WalletUnlockMaterial | undefined>
  hasRevokedCredentialForWallet(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly credentialId: CredentialId
  }): Promise<boolean>
  updateCredentialAfterUnlock(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: SignCountReliability
    readonly usedAt: Date
  }): Promise<boolean>
}

export type WalletUnlockComponents = {
  readonly store: WalletUnlockStore
  readonly challenges: ChallengeService
  readonly assertionVerifier: AssertionVerifier
}

export interface WalletUnlockTransactionBoundary {
  execute<T>(work: (components: WalletUnlockComponents) => Promise<T>): Promise<T>
}
