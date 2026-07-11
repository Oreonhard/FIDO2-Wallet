import type { CredentialDeviceType, RegistrationResponseJSON } from "@simplewebauthn/server"
import { verifyRegistrationResponse } from "@simplewebauthn/server"
import { z } from "zod"
import {
  type ChallengeId,
  ChallengeIdSchema,
  type UserId,
  UserIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type { ChallengeService } from "./challenge-service.ts"
import type { RpConfig } from "./rp-config.ts"

const Base64UrlSchema = z
  .string()
  .min(1)
  .max(16_384)
  .regex(/^[A-Za-z0-9_-]+$/u)
const AuthenticatorTransportSchema = z.union([
  z.literal("ble"),
  z.literal("cable"),
  z.literal("hybrid"),
  z.literal("internal"),
  z.literal("nfc"),
  z.literal("smart-card"),
  z.literal("usb"),
])
const ClientExtensionMetadataSchema = z.strictObject({
  prf: z.strictObject({ enabled: z.boolean().optional() }).optional(),
})
const RegistrationResponseSchema = z.strictObject({
  id: Base64UrlSchema,
  rawId: Base64UrlSchema,
  response: z.strictObject({
    clientDataJSON: Base64UrlSchema,
    attestationObject: Base64UrlSchema,
    authenticatorData: Base64UrlSchema.optional(),
    transports: z.array(AuthenticatorTransportSchema).max(8).optional(),
    publicKeyAlgorithm: z.number().int().optional(),
    publicKey: Base64UrlSchema.optional(),
  }),
  authenticatorAttachment: z.union([z.literal("cross-platform"), z.literal("platform")]).optional(),
  clientExtensionResults: ClientExtensionMetadataSchema,
  type: z.literal("public-key"),
})
const RegistrationInputSchema = z.strictObject({
  userId: UserIdSchema,
  challengeId: ChallengeIdSchema,
  response: RegistrationResponseSchema,
})

export type WebAuthnVerificationErrorCode =
  | "registration_response_invalid"
  | "registration_invalid"
  | "assertion_response_invalid"
  | "assertion_invalid"
  | "sign_count_clone_suspected"

export class WebAuthnVerificationError extends Error {
  readonly name = "WebAuthnVerificationError"
  readonly code: WebAuthnVerificationErrorCode

  constructor(code: WebAuthnVerificationErrorCode, options?: ErrorOptions) {
    super(messageForVerificationError(code), options)
    this.code = code
  }
}

export type VerifiedCredential = {
  readonly webAuthnCredentialId: string
  readonly publicKey: Uint8Array
  readonly signCount: number
  readonly deviceType: CredentialDeviceType
  readonly credentialBackedUp: boolean
}

export type RegistrationVerification = {
  readonly verified: true
  readonly credential: VerifiedCredential
  readonly clientObservedPrfEnabled: boolean
  readonly prfCapability: "client_observed_enabled_unverified_by_server" | "not_observed"
  readonly prfSelfTestRequired: true
  readonly prfUsableForWallet: false
}

export class RegistrationVerifier {
  readonly #challenges: ChallengeService
  readonly #rpConfig: RpConfig

  constructor(options: { readonly challenges: ChallengeService; readonly rpConfig: RpConfig }) {
    this.#challenges = options.challenges
    this.#rpConfig = options.rpConfig
  }

  async verify(input: {
    readonly userId: UserId
    readonly challengeId: ChallengeId
    readonly response: unknown
  }): Promise<RegistrationVerification> {
    const parsed = RegistrationInputSchema.safeParse(input)
    if (!parsed.success) {
      throw new WebAuthnVerificationError("registration_response_invalid")
    }

    const consumed = await this.#challenges.consume({
      challengeId: parsed.data.challengeId,
      userId: parsed.data.userId,
      ceremony: "registration",
    })
    const responseData = parsed.data.response.response
    const response: RegistrationResponseJSON = {
      id: parsed.data.response.id,
      rawId: parsed.data.response.rawId,
      response: {
        clientDataJSON: responseData.clientDataJSON,
        attestationObject: responseData.attestationObject,
        ...(responseData.authenticatorData === undefined
          ? {}
          : { authenticatorData: responseData.authenticatorData }),
        ...(responseData.transports === undefined ? {} : { transports: responseData.transports }),
        ...(responseData.publicKeyAlgorithm === undefined
          ? {}
          : { publicKeyAlgorithm: responseData.publicKeyAlgorithm }),
        ...(responseData.publicKey === undefined ? {} : { publicKey: responseData.publicKey }),
      },
      ...(parsed.data.response.authenticatorAttachment === undefined
        ? {}
        : { authenticatorAttachment: parsed.data.response.authenticatorAttachment }),
      clientExtensionResults: {},
      type: parsed.data.response.type,
    }

    const verification = await (async () => {
      try {
        return await verifyRegistrationResponse({
          response,
          expectedChallenge: consumed.challenge,
          expectedOrigin: [...this.#rpConfig.origins],
          expectedRPID: [...this.#rpConfig.rpIds],
          requireUserPresence: true,
          requireUserVerification: true,
        })
      } catch (error) {
        if (error instanceof Error) {
          throw new WebAuthnVerificationError("registration_invalid", { cause: error })
        }
        throw error
      }
    })()

    if (!verification.verified || !verification.registrationInfo.userVerified) {
      throw new WebAuthnVerificationError("registration_invalid")
    }
    const clientObservedPrfEnabled =
      parsed.data.response.clientExtensionResults.prf?.enabled === true
    return {
      verified: true,
      credential: {
        webAuthnCredentialId: verification.registrationInfo.credential.id,
        publicKey: verification.registrationInfo.credential.publicKey,
        signCount: verification.registrationInfo.credential.counter,
        deviceType: verification.registrationInfo.credentialDeviceType,
        credentialBackedUp: verification.registrationInfo.credentialBackedUp,
      },
      clientObservedPrfEnabled,
      prfCapability: clientObservedPrfEnabled
        ? "client_observed_enabled_unverified_by_server"
        : "not_observed",
      prfSelfTestRequired: true,
      prfUsableForWallet: false,
    }
  }
}

function messageForVerificationError(code: WebAuthnVerificationErrorCode): string {
  switch (code) {
    case "registration_response_invalid":
      return "WebAuthn registration response is invalid"
    case "registration_invalid":
      return "WebAuthn registration verification failed"
    case "assertion_response_invalid":
      return "WebAuthn assertion response is invalid"
    case "assertion_invalid":
      return "WebAuthn assertion verification failed"
    case "sign_count_clone_suspected":
      return "WebAuthn credential clone is suspected"
    default:
      return assertNever(code)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected verification error code: ${JSON.stringify(value)}`)
}
