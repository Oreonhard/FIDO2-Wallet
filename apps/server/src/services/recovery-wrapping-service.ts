import { randomBytes } from "node:crypto"
import {
  type RecoveryCompleteRequest,
  type RecoveryCompleteResponse,
  RecoveryCompleteResponseSchema,
  type RecoveryOptionsResponse,
  RecoveryOptionsResponseSchema,
  type RecoveryWrappingsRequest,
  type RecoveryWrappingsResponse,
  RecoveryWrappingsResponseSchema,
} from "../../../../packages/protocol/src/future-schemas.ts"
import type { UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas } from "../db/ids.ts"
import type { RecoveryWrappingWrite } from "../repositories/wallet-recovery-wrappings-repository.ts"
import type { WalletCompletionKeyWrappingWrite } from "../wallet-completion/repositories.ts"
import type { RegisteredCredentialWrite } from "../wallet-registration/repositories.ts"
import type { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RegistrationVerifier } from "../webauthn/registration-verifier.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import { RecoveryError } from "./recovery-errors.ts"
import {
  assertStoredRecoveryMaterial,
  recoveryKeyWrappingFor,
  recoveryMaterial,
} from "./recovery-key-wrapping.ts"
import {
  challengeFromRegistration,
  primaryRpId,
  recoveryRegistrationChallengeId,
  recoveryRegistrationOptions,
} from "./recovery-registration.ts"

const ORIGIN_ALLOWLIST_VERSION = 1
const RANDOM_ID_BYTES = 18

export type RecoveryWalletMaterial = {
  readonly walletId: WalletId
  readonly walletVersion: number
  readonly blobVersion: number
  readonly dekId: RecoveryWrappingWrite["dekId"]
  readonly aeadAlg: "AES-GCM-256"
  readonly encryptedWalletBlob: string
  readonly encryptedBlobNonce: string
  readonly encryptedBlobAad: string
  readonly recoveryWrappings: readonly RecoveryWrappingWrite[]
}

export interface RecoveryStore {
  createRecoveryWrapping(input: RecoveryWrappingWrite): Promise<boolean>
  getRecoveryMaterial(
    userId: UserId,
    walletId: WalletId,
  ): Promise<RecoveryWalletMaterial | undefined>
  completeRecovery(input: {
    readonly credential: RegisteredCredentialWrite
    readonly keyWrapping: WalletCompletionKeyWrappingWrite
  }): Promise<boolean>
}

export class RecoveryWrappingService {
  readonly #store: RecoveryStore
  readonly #challenges: ChallengeService
  readonly #registrationVerifier: RegistrationVerifier
  readonly #rpConfig: RpConfig

  constructor(options: {
    readonly store: RecoveryStore
    readonly challenges: ChallengeService
    readonly registrationVerifier: RegistrationVerifier
    readonly rpConfig: RpConfig
  }) {
    this.#store = options.store
    this.#challenges = options.challenges
    this.#registrationVerifier = options.registrationVerifier
    this.#rpConfig = options.rpConfig
  }

  async wrappings(
    userId: UserId,
    walletId: WalletId,
    request: RecoveryWrappingsRequest,
  ): Promise<RecoveryWrappingsResponse> {
    const rpId = primaryRpId(this.#rpConfig)
    const material = recoveryMaterial({ userId, walletId, request, rpId })
    const stored = await this.#store.createRecoveryWrapping({
      id: DatabaseIdSchemas.recoveryWrapping.parse(
        `recovery_wrapping_${randomBytes(RANDOM_ID_BYTES).toString("base64url")}`,
      ),
      userId,
      walletId,
      walletVersion: request.walletVersion,
      dekId: request.dekId,
      recoveryMethodType: request.recoveryMethodType,
      recoveryKeyId: DatabaseIdSchemas.recoveryKey.parse(request.recoveryKeyId),
      kdfAlg: request.kdfAlg,
      kdfSalt: request.kdfSalt,
      kdfInfo: request.kdfInfo,
      kdfInfoHash: material.kdfInfoHash,
      wrappingAlg: request.wrappingAlg,
      wrappingVersion: request.wrappingVersion,
      wrappedDek: request.wrappedDEK,
      wrappedDekNonce: request.wrappedDEKNonce,
      wrappedDekAadHash: request.wrappedDEKAad,
    })
    if (!stored) throw new RecoveryError("recovery_conflict")
    return RecoveryWrappingsResponseSchema.parse({
      stored: true,
      walletId,
      wrappingVersion: request.wrappingVersion,
    })
  }

  async options(userId: UserId, walletId: WalletId): Promise<RecoveryOptionsResponse> {
    const material = await this.#store.getRecoveryMaterial(userId, walletId)
    if (material === undefined || material.recoveryWrappings.length === 0) {
      throw new RecoveryError("wallet_not_found")
    }
    const registrationOptions = await recoveryRegistrationOptions({
      challenges: this.#challenges,
      userId,
      walletId,
      rpConfig: this.#rpConfig,
    })
    return RecoveryOptionsResponseSchema.parse({
      walletId,
      walletVersion: material.walletVersion,
      blobVersion: material.blobVersion,
      dekId: material.dekId,
      aeadAlg: material.aeadAlg,
      encryptedWalletBlob: material.encryptedWalletBlob,
      encryptedBlobNonce: material.encryptedBlobNonce,
      encryptedBlobAad: material.encryptedBlobAad,
      recoveryWrappings: material.recoveryWrappings.map((wrapping) => ({
        recoveryKeyId: wrapping.recoveryKeyId,
        recoveryMethodType: wrapping.recoveryMethodType,
        walletVersion: wrapping.walletVersion,
        dekId: wrapping.dekId,
        kdfAlg: wrapping.kdfAlg,
        kdfSalt: wrapping.kdfSalt,
        kdfInfo: wrapping.kdfInfo,
        wrappingAlg: wrapping.wrappingAlg,
        wrappingVersion: wrapping.wrappingVersion,
        wrappedDEK: wrapping.wrappedDek,
        wrappedDEKNonce: wrapping.wrappedDekNonce,
        wrappedDEKAad: wrapping.wrappedDekAadHash,
      })),
      registrationOptions,
    })
  }

  async complete(
    userId: UserId,
    walletId: WalletId,
    request: RecoveryCompleteRequest,
  ): Promise<RecoveryCompleteResponse> {
    const material = await this.#store.getRecoveryMaterial(userId, walletId)
    if (material === undefined) throw new RecoveryError("wallet_not_found")
    if (material.walletVersion !== request.expectedWalletVersion) {
      throw new RecoveryError("recovery_conflict")
    }
    const credentialId = request.keyWrapping.credentialId
    const rpId = primaryRpId(this.#rpConfig)
    for (const wrapping of material.recoveryWrappings) {
      assertStoredRecoveryMaterial({ userId, walletId, wrapping, rpId })
    }
    const keyWrapping = recoveryKeyWrappingFor({
      userId,
      walletId,
      credentialId,
      material,
      request,
      rpId,
    })
    const challenge = challengeFromRegistration(
      request.registrationResponse.response.clientDataJSON,
    )
    const verified = await this.#registrationVerifier.verify({
      userId,
      challengeId: recoveryRegistrationChallengeId(walletId, challenge),
      response: request.registrationResponse,
    })
    const stored = await this.#store.completeRecovery({
      credential: {
        id: credentialId,
        userId,
        webAuthnCredentialId: verified.credential.webAuthnCredentialId,
        publicKeyCose: verified.credential.publicKey,
        signCount: verified.credential.signCount,
        signCountReliability: "unknown",
        transports: request.registrationResponse.response.transports ?? [],
        backupEligible: verified.credential.deviceType === "multiDevice",
        backupState: verified.credential.credentialBackedUp,
        userVerifiedRequired: true,
        clientObservedPrfEnabled: request.clientObservedPrfEnabled,
        prfSelfTestPassed: true,
        rpId,
        originAllowlistVersion: ORIGIN_ALLOWLIST_VERSION,
        deviceName: request.deviceName,
      },
      keyWrapping,
    })
    if (!stored) throw new RecoveryError("recovery_conflict")
    return RecoveryCompleteResponseSchema.parse({
      recovered: true,
      walletId,
      credentialId,
      walletVersion: material.walletVersion,
    })
  }
}
