import type { AuthenticationResponseJSON, CredentialDeviceType } from "@simplewebauthn/server"
import { verifyAuthenticationResponse } from "@simplewebauthn/server"
import { z } from "zod"
import {
  type ChallengeId,
  ChallengeIdSchema,
  type UserId,
  UserIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type { ChallengeService } from "./challenge-service.ts"
import { type VerifiedCredential, WebAuthnVerificationError } from "./registration-verifier.ts"
import type { RpConfig } from "./rp-config.ts"

const Base64UrlSchema = z
  .string()
  .min(1)
  .max(16_384)
  .regex(/^[A-Za-z0-9_-]+$/u)
const AssertionResponseSchema = z.strictObject({
  id: Base64UrlSchema,
  rawId: Base64UrlSchema,
  response: z.strictObject({
    clientDataJSON: Base64UrlSchema,
    authenticatorData: Base64UrlSchema,
    signature: Base64UrlSchema,
    userHandle: Base64UrlSchema.optional(),
  }),
  authenticatorAttachment: z.union([z.literal("cross-platform"), z.literal("platform")]).optional(),
  clientExtensionResults: z.strictObject({}),
  type: z.literal("public-key"),
})
const CredentialSchema = z.strictObject({
  webAuthnCredentialId: Base64UrlSchema,
  publicKey: z.instanceof(Uint8Array),
  signCount: z.number().int().nonnegative(),
  deviceType: z.union([z.literal("singleDevice"), z.literal("multiDevice")]),
  credentialBackedUp: z.boolean(),
})
const AssertionInputSchema = z.strictObject({
  userId: UserIdSchema,
  challengeId: ChallengeIdSchema,
  credential: CredentialSchema,
  response: AssertionResponseSchema,
})

export type SignCountPolicyResult =
  | { readonly accepted: false; readonly code: "sign_count_clone_suspected" }
  | {
      readonly accepted: true
      readonly nextSignCount: number
      readonly policy: "advanced" | "zero_counter_unreliable" | "multi_device_counter_unreliable"
    }

export function evaluateSignCount(input: {
  readonly storedSignCount: number
  readonly assertedSignCount: number
  readonly deviceType: CredentialDeviceType
}): SignCountPolicyResult {
  switch (input.deviceType) {
    case "multiDevice":
      return {
        accepted: true,
        nextSignCount: Math.max(input.storedSignCount, input.assertedSignCount),
        policy: "multi_device_counter_unreliable",
      }
    case "singleDevice":
      if (input.storedSignCount > 0 && input.assertedSignCount <= input.storedSignCount) {
        return { accepted: false, code: "sign_count_clone_suspected" }
      }
      if (input.assertedSignCount === 0) {
        return {
          accepted: true,
          nextSignCount: input.storedSignCount,
          policy: "zero_counter_unreliable",
        }
      }
      return { accepted: true, nextSignCount: input.assertedSignCount, policy: "advanced" }
    default:
      return assertNever(input.deviceType)
  }
}

export type AssertionVerification = {
  readonly verified: true
  readonly userVerified: true
  readonly nextSignCount: number
  readonly signCountPolicy:
    | "advanced"
    | "zero_counter_unreliable"
    | "multi_device_counter_unreliable"
}

export class AssertionVerifier {
  readonly #challenges: ChallengeService
  readonly #rpConfig: RpConfig

  constructor(options: { readonly challenges: ChallengeService; readonly rpConfig: RpConfig }) {
    this.#challenges = options.challenges
    this.#rpConfig = options.rpConfig
  }

  async verify(input: {
    readonly userId: UserId
    readonly challengeId: ChallengeId
    readonly credential: VerifiedCredential
    readonly response: unknown
  }): Promise<AssertionVerification> {
    const parsed = AssertionInputSchema.safeParse(input)
    if (!parsed.success) throw new WebAuthnVerificationError("assertion_response_invalid")
    const consumed = await this.#challenges.consume({
      challengeId: parsed.data.challengeId,
      userId: parsed.data.userId,
      ceremony: "authentication",
    })
    const responseData = parsed.data.response.response
    const response: AuthenticationResponseJSON = {
      id: parsed.data.response.id,
      rawId: parsed.data.response.rawId,
      response: {
        clientDataJSON: responseData.clientDataJSON,
        authenticatorData: responseData.authenticatorData,
        signature: responseData.signature,
        ...(responseData.userHandle === undefined ? {} : { userHandle: responseData.userHandle }),
      },
      ...(parsed.data.response.authenticatorAttachment === undefined
        ? {}
        : { authenticatorAttachment: parsed.data.response.authenticatorAttachment }),
      clientExtensionResults: {},
      type: parsed.data.response.type,
    }

    const verification = await (async () => {
      try {
        return await verifyAuthenticationResponse({
          response,
          expectedChallenge: consumed.challenge,
          expectedOrigin: [...this.#rpConfig.origins],
          expectedRPID: [...this.#rpConfig.rpIds],
          credential: {
            id: parsed.data.credential.webAuthnCredentialId,
            publicKey: parsed.data.credential.publicKey,
            counter: 0,
          },
          requireUserVerification: true,
        })
      } catch (error) {
        if (error instanceof Error) {
          throw new WebAuthnVerificationError("assertion_invalid", { cause: error })
        }
        throw error
      }
    })()

    if (
      !verification.verified ||
      !verification.authenticationInfo.userVerified ||
      verification.authenticationInfo.credentialDeviceType !== parsed.data.credential.deviceType
    ) {
      throw new WebAuthnVerificationError("assertion_invalid")
    }
    const signCount = evaluateSignCount({
      storedSignCount: parsed.data.credential.signCount,
      assertedSignCount: verification.authenticationInfo.newCounter,
      deviceType: parsed.data.credential.deviceType,
    })
    if (!signCount.accepted) {
      throw new WebAuthnVerificationError("sign_count_clone_suspected")
    }
    return {
      verified: true,
      userVerified: true,
      nextSignCount: signCount.nextSignCount,
      signCountPolicy: signCount.policy,
    }
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected credential device type: ${JSON.stringify(value)}`)
}
