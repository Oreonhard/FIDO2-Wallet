import { randomBytes } from "node:crypto"
import {
  type ChallengeId,
  ChallengeIdSchema,
  type UserId,
  type WalletId,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type {
  PrfSelfTestOptionsResponse,
  PrfSelfTestVerifyRequest,
  PrfSelfTestVerifyResponse,
  WalletCompleteRequest,
  WalletCompleteResponse,
} from "../../../../packages/protocol/src/schemas.ts"
import { PrfSelfTestOptionsResponseSchema } from "../../../../packages/protocol/src/schemas.ts"
import { DatabaseIdSchemas } from "../db/ids.ts"
import type { SignCountReliability } from "../repositories/webauthn-credentials-repository.ts"
import type { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import type { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import { WalletCompletionError } from "./errors.ts"
import { completionMaterial, expectedPrfInput } from "./material.ts"
import type {
  WalletCompletionComponents,
  WalletCompletionStore,
  WalletCompletionTransactionBoundary,
} from "./repositories.ts"

const SELF_TEST_CHALLENGE_TTL_MS = 120_000

export class WalletCompletionService {
  readonly #store: WalletCompletionStore
  readonly #challenges: ChallengeService
  readonly #assertionVerifier: AssertionVerifier
  readonly #rpConfig: RpConfig
  readonly #transactionBoundary: WalletCompletionTransactionBoundary | undefined

  constructor(options: {
    readonly store: WalletCompletionStore
    readonly challenges: ChallengeService
    readonly assertionVerifier: AssertionVerifier
    readonly rpConfig: RpConfig
    readonly transactionBoundary?: WalletCompletionTransactionBoundary
  }) {
    this.#store = options.store
    this.#challenges = options.challenges
    this.#assertionVerifier = options.assertionVerifier
    this.#rpConfig = options.rpConfig
    this.#transactionBoundary = options.transactionBoundary
  }

  async options(userId: UserId, walletId: WalletId): Promise<PrfSelfTestOptionsResponse> {
    return this.withTransaction((service) => service.optionsWithoutTransaction(userId, walletId))
  }

  async verify(
    userId: UserId,
    walletId: WalletId,
    request: PrfSelfTestVerifyRequest,
  ): Promise<PrfSelfTestVerifyResponse> {
    return this.withTransaction((service) =>
      service.verifyWithoutTransaction(userId, walletId, request),
    )
  }

  async complete(
    userId: UserId,
    walletId: WalletId,
    request: WalletCompleteRequest,
  ): Promise<WalletCompleteResponse> {
    return this.withTransaction((service) =>
      service.completeWithoutTransaction(userId, walletId, request),
    )
  }

  private async withTransaction<T>(
    work: (service: WalletCompletionService) => Promise<T>,
  ): Promise<T> {
    if (this.#transactionBoundary === undefined) return work(this)
    return this.#transactionBoundary.execute((components) => work(this.withComponents(components)))
  }

  private withComponents(components: WalletCompletionComponents): WalletCompletionService {
    return new WalletCompletionService({ ...components, rpConfig: this.#rpConfig })
  }

  private async optionsWithoutTransaction(
    userId: UserId,
    walletId: WalletId,
  ): Promise<PrfSelfTestOptionsResponse> {
    await this.requireInitializingWallet(userId, walletId)
    const credentials = await this.#store.listEligibleCredentials(userId)
    if (credentials.length === 0) throw new WalletCompletionError("no_eligible_credentials")
    const issued = await this.#challenges.issue({
      id: selfTestChallengeIdForWallet(walletId),
      userId,
      ceremony: "authentication",
      ttlMs: SELF_TEST_CHALLENGE_TTL_MS,
    })
    const prfInputsByCredential: Record<string, { readonly first: string }> = {}
    for (const credential of credentials) {
      prfInputsByCredential[credential.id] = {
        first: expectedPrfInput({
          userId,
          walletId,
          credentialId: credential.id,
          wrappingVersion: WrappingVersionSchema.parse(1),
          rpId: primaryRpId(this.#rpConfig),
        }),
      }
    }
    return PrfSelfTestOptionsResponseSchema.parse({
      challenge: issued.challenge,
      allowCredentials: credentials.map((credential) => ({
        type: "public-key",
        id: credential.id,
      })),
      userVerification: "required",
      prfInputsByCredential,
    })
  }

  private async verifyWithoutTransaction(
    userId: UserId,
    walletId: WalletId,
    request: PrfSelfTestVerifyRequest,
  ): Promise<PrfSelfTestVerifyResponse> {
    await this.requireInitializingWallet(userId, walletId)
    const credential = await this.#store.findCredential(userId, request.credentialId)
    if (credential === undefined || !credential.clientObservedPrfEnabled) {
      throw new WalletCompletionError("credential_map_mismatch")
    }
    const verification = await this.#assertionVerifier.verify({
      userId,
      challengeId: selfTestChallengeIdForWallet(walletId),
      credential: {
        webAuthnCredentialId: credential.webAuthnCredentialId,
        publicKey: credential.publicKeyCose,
        signCount: credential.signCount,
        deviceType: credential.backupEligible ? "multiDevice" : "singleDevice",
        credentialBackedUp: credential.backupState,
      },
      response: request.assertionResponse,
    })
    const updated = await this.#store.updateCredentialAfterSelfTest({
      userId,
      credentialId: credential.id,
      expectedSignCount: credential.signCount,
      nextSignCount: verification.nextSignCount,
      reliability: reliabilityForPolicy(verification.signCountPolicy),
      usedAt: new Date(),
    })
    if (!updated) throw new WalletCompletionError("wallet_completion_conflict")
    return { verified: true, credentialId: credential.id }
  }

  private async completeWithoutTransaction(
    userId: UserId,
    walletId: WalletId,
    request: WalletCompleteRequest,
  ): Promise<WalletCompleteResponse> {
    const wallet = await this.#store.findWallet(userId, walletId)
    if (wallet === undefined) throw new WalletCompletionError("wallet_not_found")
    if (wallet.status !== "initializing")
      throw new WalletCompletionError("wallet_already_completed")
    if (wallet.walletVersion !== request.walletVersion) {
      throw new WalletCompletionError("stale_wallet_version")
    }
    const credential = await this.#store.findCredential(userId, request.keyWrapping.credentialId)
    if (credential === undefined) throw new WalletCompletionError("credential_map_mismatch")
    if (!credential.prfSelfTestPassed) throw new WalletCompletionError("prf_self_test_required")
    const material = completionMaterial({
      userId,
      walletId,
      request,
      rpId: primaryRpId(this.#rpConfig),
    })
    const result = await this.#store.completeWallet({
      userId,
      walletId,
      expectedWalletVersion: request.walletVersion,
      ciphertext: {
        encryptedBlob: request.encryptedWalletBlob,
        encryptedBlobNonce: request.encryptedBlobNonce,
        encryptedBlobAadHash: request.encryptedBlobAad,
        blobVersion: request.blobVersion,
        aeadAlg: request.aeadAlg,
        dekId: request.dekId,
      },
      keyWrapping: {
        id: DatabaseIdSchemas.keyWrapping.parse(
          `wrapping_${randomBytes(18).toString("base64url")}`,
        ),
        userId,
        walletId,
        walletVersion: request.walletVersion,
        credentialId: request.keyWrapping.credentialId,
        dekId: request.dekId,
        prfInput: request.keyWrapping.prfInput,
        prfInputHash: material.prfInputHash,
        kdfAlg: request.keyWrapping.kdfAlg,
        kdfInfo: request.keyWrapping.kdfInfo,
        kdfInfoHash: material.kdfInfoHash,
        wrappingAlg: request.keyWrapping.wrappingAlg,
        wrappingVersion: request.keyWrapping.wrappingVersion,
        wrappedDek: request.keyWrapping.wrappedDEK,
        wrappedDekNonce: request.keyWrapping.wrappedDEKNonce,
        wrappedDekAadHash: request.keyWrapping.wrappedDEKAad,
      },
    })
    switch (result.kind) {
      case "completed":
        return { walletId, created: true, walletVersion: result.walletVersion }
      case "wallet_not_found":
        throw new WalletCompletionError("wallet_not_found")
      case "wallet_already_completed":
        throw new WalletCompletionError("wallet_already_completed")
      case "credential_not_verified":
        throw new WalletCompletionError("prf_self_test_required")
      case "conflict":
        throw new WalletCompletionError("wallet_completion_conflict")
      default:
        return assertNever(result)
    }
  }

  private async requireInitializingWallet(userId: UserId, walletId: WalletId): Promise<void> {
    const wallet = await this.#store.findWallet(userId, walletId)
    if (wallet === undefined) throw new WalletCompletionError("wallet_not_found")
    if (wallet.status !== "initializing")
      throw new WalletCompletionError("wallet_already_completed")
  }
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

function selfTestChallengeIdForWallet(walletId: WalletId): ChallengeId {
  return ChallengeIdSchema.parse(`challenge_${walletId.slice("wallet_".length)}_prf_self_test`)
}

function primaryRpId(rpConfig: RpConfig): string {
  const rpId = rpConfig.rpIds[0]
  if (rpId === undefined) throw new WalletCompletionError("wallet_completion_conflict")
  return rpId
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected wallet completion state: ${JSON.stringify(value)}`)
}
