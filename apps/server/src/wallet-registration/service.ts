import { randomBytes } from "node:crypto"
import {
  type ChallengeId,
  ChallengeIdSchema,
  CredentialIdSchema,
  type UserId,
  type WalletId,
  WalletIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type {
  RegistrationVerifyRequest,
  RegistrationVerifyResponse,
  WalletInitRequest,
  WalletInitResponse,
} from "../../../../packages/protocol/src/schemas.ts"
import { WalletInitResponseSchema } from "../../../../packages/protocol/src/schemas.ts"
import type { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RegistrationVerifier } from "../webauthn/registration-verifier.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import type {
  WalletRegistrationComponents,
  WalletRegistrationCredentialsRepository,
  WalletRegistrationTransactionBoundary,
  WalletRegistrationWalletsRepository,
} from "./repositories.ts"

const WALLET_VERSION = 1
const REGISTRATION_TIMEOUT_MS = 120_000
const ORIGIN_ALLOWLIST_VERSION = 1
const SUPPORTED_REGISTRATION_ALGORITHMS = [-7, -8] as const
const USER_HANDLE_BYTES = 32
const RANDOM_ID_BYTES = 18

export type WalletRegistrationErrorCode =
  | "wallet_id_collision"
  | "wallet_not_found"
  | "wallet_not_initializing"
  | "registration_challenge_collision"
  | "credential_id_collision"
  | "prf_not_observed"

export class WalletRegistrationError extends Error {
  readonly name = "WalletRegistrationError"
  readonly code: WalletRegistrationErrorCode

  constructor(code: WalletRegistrationErrorCode) {
    super(messageForWalletRegistrationError(code))
    this.code = code
  }
}

export class WalletRegistrationService {
  readonly #wallets: WalletRegistrationWalletsRepository
  readonly #credentials: WalletRegistrationCredentialsRepository
  readonly #challenges: ChallengeService
  readonly #registrationVerifier: RegistrationVerifier
  readonly #rpConfig: RpConfig
  readonly #transactionBoundary: WalletRegistrationTransactionBoundary | undefined

  constructor(options: {
    readonly wallets: WalletRegistrationWalletsRepository
    readonly credentials: WalletRegistrationCredentialsRepository
    readonly challenges: ChallengeService
    readonly registrationVerifier: RegistrationVerifier
    readonly rpConfig: RpConfig
    readonly transactionBoundary?: WalletRegistrationTransactionBoundary
  }) {
    this.#wallets = options.wallets
    this.#credentials = options.credentials
    this.#challenges = options.challenges
    this.#registrationVerifier = options.registrationVerifier
    this.#rpConfig = options.rpConfig
    this.#transactionBoundary = options.transactionBoundary
  }

  async init(userId: UserId, request: WalletInitRequest): Promise<WalletInitResponse> {
    if (this.#transactionBoundary !== undefined) {
      return this.#transactionBoundary.execute((components) =>
        this.withComponents(components).initWithoutTransaction(userId, request),
      )
    }
    return this.initWithoutTransaction(userId, request)
  }

  async verify(
    userId: UserId,
    request: RegistrationVerifyRequest,
  ): Promise<RegistrationVerifyResponse> {
    if (this.#transactionBoundary !== undefined) {
      return this.#transactionBoundary.execute((components) =>
        this.withComponents(components).verifyWithoutTransaction(userId, request),
      )
    }
    return this.verifyWithoutTransaction(userId, request)
  }

  async requireOwnedInitializingWallet(userId: UserId, walletId: WalletId): Promise<void> {
    const wallet = await this.#wallets.findById(userId, walletId)
    if (wallet === undefined) throw new WalletRegistrationError("wallet_not_found")
    if (wallet.status !== "initializing" || wallet.walletVersion !== WALLET_VERSION) {
      throw new WalletRegistrationError("wallet_not_initializing")
    }
  }

  private withComponents(components: WalletRegistrationComponents): WalletRegistrationService {
    return new WalletRegistrationService({ ...components, rpConfig: this.#rpConfig })
  }

  private async initWithoutTransaction(
    userId: UserId,
    request: WalletInitRequest,
  ): Promise<WalletInitResponse> {
    void request
    const identity = createWalletIdentity()
    const created = await this.#wallets.create({
      id: identity.walletId,
      userId,
      status: "initializing",
    })
    if (!created) throw new WalletRegistrationError("wallet_id_collision")

    const issued = await this.#challenges.issue({
      id: identity.challengeId,
      userId,
      ceremony: "registration",
    })
    if (issued.id !== identity.challengeId) {
      throw new WalletRegistrationError("registration_challenge_collision")
    }

    const rpId = primaryRpId(this.#rpConfig)
    return WalletInitResponseSchema.parse({
      walletId: identity.walletId,
      walletVersion: WALLET_VERSION,
      serverRandom: randomBytes(32).toString("base64url"),
      registrationOptions: {
        challenge: issued.challenge,
        rp: { id: rpId, name: this.#rpConfig.rpName },
        user: {
          id: randomBytes(USER_HANDLE_BYTES).toString("base64url"),
          name: "wallet-user@example.invalid",
          displayName: "Wallet User",
        },
        pubKeyCredParams: SUPPORTED_REGISTRATION_ALGORITHMS.map((alg) => ({
          type: "public-key",
          alg,
        })),
        timeout: REGISTRATION_TIMEOUT_MS,
        attestation: "none",
        excludeCredentials: [],
        authenticatorSelection: {
          residentKey: "required",
          requireResidentKey: true,
          userVerification: "required",
        },
        extensions: { prf: {} },
      },
    })
  }

  private async verifyWithoutTransaction(
    userId: UserId,
    request: RegistrationVerifyRequest,
  ): Promise<RegistrationVerifyResponse> {
    await this.requireOwnedInitializingWallet(userId, request.walletId)

    const verification = await this.#registrationVerifier.verify({
      userId,
      challengeId: registrationChallengeIdForWallet(request.walletId),
      response: request.registrationResponse,
    })
    if (!verification.clientObservedPrfEnabled) {
      throw new WalletRegistrationError("prf_not_observed")
    }

    const credentialId = CredentialIdSchema.parse(
      `cred_${randomBytes(RANDOM_ID_BYTES).toString("base64url")}`,
    )
    const created = await this.#credentials.create({
      id: credentialId,
      userId,
      webAuthnCredentialId: verification.credential.webAuthnCredentialId,
      publicKeyCose: verification.credential.publicKey,
      signCount: verification.credential.signCount,
      signCountReliability: "unknown",
      transports: request.registrationResponse.response.transports ?? [],
      backupEligible: verification.credential.deviceType === "multiDevice",
      backupState: verification.credential.credentialBackedUp,
      userVerifiedRequired: true,
      clientObservedPrfEnabled: verification.clientObservedPrfEnabled,
      prfSelfTestPassed: false,
      rpId: primaryRpId(this.#rpConfig),
      originAllowlistVersion: ORIGIN_ALLOWLIST_VERSION,
      ...(request.registrationResponse.authenticatorAttachment === undefined
        ? {}
        : { authenticatorAttachment: request.registrationResponse.authenticatorAttachment }),
      deviceName: request.deviceName,
    })
    if (!created) throw new WalletRegistrationError("credential_id_collision")

    return {
      credentialId,
      registered: true,
      prfCapabilityStatus: "client_observed_enabled_unverified_by_server",
    }
  }
}

function createWalletIdentity(): {
  readonly walletId: WalletId
  readonly challengeId: ChallengeId
} {
  const suffix = randomBytes(RANDOM_ID_BYTES).toString("base64url")
  return {
    walletId: WalletIdSchema.parse(`wallet_${suffix}`),
    challengeId: ChallengeIdSchema.parse(`challenge_${suffix}`),
  }
}

function registrationChallengeIdForWallet(walletId: WalletId): ChallengeId {
  return ChallengeIdSchema.parse(`challenge_${walletId.slice("wallet_".length)}`)
}

function primaryRpId(rpConfig: RpConfig): string {
  const rpId = rpConfig.rpIds[0]
  if (rpId === undefined) throw new WalletRegistrationError("registration_challenge_collision")
  return rpId
}

function messageForWalletRegistrationError(code: WalletRegistrationErrorCode): string {
  switch (code) {
    case "wallet_id_collision":
      return "Wallet ID collision"
    case "wallet_not_found":
      return "Wallet was not found"
    case "wallet_not_initializing":
      return "Wallet is not initializing"
    case "registration_challenge_collision":
      return "Registration challenge collision"
    case "credential_id_collision":
      return "Credential ID collision"
    case "prf_not_observed":
      return "PRF capability was not observed during registration"
    default:
      return assertNever(code)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected wallet registration error: ${JSON.stringify(value)}`)
}
