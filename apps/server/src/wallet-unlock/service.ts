import {
  type ChallengeId,
  ChallengeIdSchema,
  type UserId,
  type WalletId,
} from "../../../../packages/protocol/src/ids.ts"
import type {
  UnlockOptionsResponse,
  UnlockVerifyRequest,
  UnlockVerifyResponse,
} from "../../../../packages/protocol/src/schemas.ts"
import {
  UnlockOptionsResponseSchema,
  UnlockVerifyResponseSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import type { SignCountReliability } from "../repositories/webauthn-credentials-repository.ts"
import { expectedPrfInput } from "../wallet-completion/material.ts"
import type { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import type { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import { WalletUnlockError } from "./errors.ts"
import type {
  WalletUnlockComponents,
  WalletUnlockMaterial,
  WalletUnlockStore,
  WalletUnlockTransactionBoundary,
} from "./repositories.ts"

const UNLOCK_CHALLENGE_TTL_MS = 120_000

export class WalletUnlockService {
  readonly #store: WalletUnlockStore
  readonly #challenges: ChallengeService
  readonly #assertionVerifier: AssertionVerifier
  readonly #rpConfig: RpConfig
  readonly #transactionBoundary: WalletUnlockTransactionBoundary | undefined

  constructor(options: {
    readonly store: WalletUnlockStore
    readonly challenges: ChallengeService
    readonly assertionVerifier: AssertionVerifier
    readonly rpConfig: RpConfig
    readonly transactionBoundary?: WalletUnlockTransactionBoundary
  }) {
    this.#store = options.store
    this.#challenges = options.challenges
    this.#assertionVerifier = options.assertionVerifier
    this.#rpConfig = options.rpConfig
    this.#transactionBoundary = options.transactionBoundary
  }

  async options(userId: UserId, walletId: WalletId): Promise<UnlockOptionsResponse> {
    return this.withTransaction((service) => service.optionsWithoutTransaction(userId, walletId))
  }

  async verify(
    userId: UserId,
    walletId: WalletId,
    request: UnlockVerifyRequest,
  ): Promise<UnlockVerifyResponse> {
    return this.withTransaction((service) =>
      service.verifyWithoutTransaction(userId, walletId, request),
    )
  }

  private async withTransaction<T>(work: (service: WalletUnlockService) => Promise<T>): Promise<T> {
    if (this.#transactionBoundary === undefined) return work(this)
    return this.#transactionBoundary.execute((components) => work(this.withComponents(components)))
  }

  private withComponents(components: WalletUnlockComponents): WalletUnlockService {
    return new WalletUnlockService({ ...components, rpConfig: this.#rpConfig })
  }

  private async optionsWithoutTransaction(
    userId: UserId,
    walletId: WalletId,
  ): Promise<UnlockOptionsResponse> {
    const materials = await this.#store.listEligibleMaterials(userId, walletId)
    if (materials === undefined) throw new WalletUnlockError("wallet_not_found")
    if (materials.length === 0) throw new WalletUnlockError("no_eligible_credentials")
    const rpId = primaryRpId(this.#rpConfig)
    const issued = await this.#challenges.issue({
      id: unlockChallengeIdForWallet(walletId),
      userId,
      ceremony: "authentication",
      ttlMs: UNLOCK_CHALLENGE_TTL_MS,
    })
    const prfInputsByCredential: Record<string, { readonly first: string }> = {}
    for (const material of materials) {
      const expected = expectedUnlockPrfInput({ material, userId, rpId })
      if (material.keyWrapping.prfInput !== expected) {
        throw new WalletUnlockError("credential_map_mismatch")
      }
      prfInputsByCredential[material.credential.id] = { first: material.keyWrapping.prfInput }
    }
    return UnlockOptionsResponseSchema.parse({
      challenge: issued.challenge,
      allowCredentials: materials.map((material) => ({
        type: "public-key",
        id: material.credential.id,
      })),
      userVerification: "required",
      prfInputsByCredential,
    })
  }

  private async verifyWithoutTransaction(
    userId: UserId,
    walletId: WalletId,
    request: UnlockVerifyRequest,
  ): Promise<UnlockVerifyResponse> {
    const material = await this.#store.findMaterialForCredential({
      userId,
      walletId,
      credentialId: request.credentialId,
    })
    if (material === undefined) throw new WalletUnlockError("credential_map_mismatch")
    const verification = await this.#assertionVerifier.verify({
      userId,
      challengeId: unlockChallengeIdForWallet(walletId),
      credential: {
        webAuthnCredentialId: material.credential.webAuthnCredentialId,
        publicKey: material.credential.publicKeyCose,
        signCount: material.credential.signCount,
        deviceType: material.credential.backupEligible ? "multiDevice" : "singleDevice",
        credentialBackedUp: material.credential.backupState,
      },
      response: request.assertionResponse,
    })
    const updated = await this.#store.updateCredentialAfterUnlock({
      userId,
      credentialId: material.credential.id,
      expectedSignCount: material.credential.signCount,
      nextSignCount: verification.nextSignCount,
      reliability: reliabilityForPolicy(verification.signCountPolicy),
      usedAt: new Date(),
    })
    if (!updated) throw new WalletUnlockError("wallet_unlock_conflict")
    return UnlockVerifyResponseSchema.parse({
      verified: true,
      walletId,
      walletVersion: material.walletVersion,
      ...material.ciphertext,
      keyWrapping: material.keyWrapping,
    })
  }
}

function expectedUnlockPrfInput(input: {
  readonly material: WalletUnlockMaterial
  readonly userId: UserId
  readonly rpId: string
}): string {
  return expectedPrfInput({
    userId: input.userId,
    walletId: input.material.walletId,
    credentialId: input.material.credential.id,
    wrappingVersion: input.material.keyWrapping.wrappingVersion,
    rpId: input.rpId,
  })
}

function reliabilityForPolicy(
  policy: "advanced" | "zero_counter_unreliable" | "multi_device_counter_unreliable",
): SignCountReliability {
  switch (policy) {
    case "advanced":
      return "reliable"
    case "zero_counter_unreliable":
      return "unknown"
    case "multi_device_counter_unreliable":
      return "unreliable_sync_passkey"
    default:
      return assertNever(policy)
  }
}

function unlockChallengeIdForWallet(walletId: WalletId): ChallengeId {
  return ChallengeIdSchema.parse(`challenge_${walletId.slice("wallet_".length)}_unlock`)
}

function primaryRpId(rpConfig: RpConfig): string {
  const rpId = rpConfig.rpIds[0]
  if (rpId === undefined) throw new WalletUnlockError("wallet_unlock_conflict")
  return rpId
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected wallet unlock state: ${JSON.stringify(value)}`)
}
