import { Buffer } from "node:buffer"
import { randomBytes } from "node:crypto"
import {
  ChallengeIdSchema,
  type UserId,
  type WalletId,
} from "../../../../packages/protocol/src/ids.ts"
import { encodeBytesToBase64Url, sha256 } from "../../../../packages/protocol/src/index.ts"
import {
  type WalletRegistrationOptions,
  WalletRegistrationOptionsSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import type { ChallengeService } from "../webauthn/challenge-service.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import { RecoveryError } from "./recovery-errors.ts"

const REGISTRATION_TIMEOUT_MS = 120_000
const SUPPORTED_REGISTRATION_ALGORITHMS = [-7, -8] as const
const USER_HANDLE_BYTES = 32

export async function recoveryRegistrationOptions(input: {
  readonly challenges: ChallengeService
  readonly userId: UserId
  readonly walletId: WalletId
  readonly rpConfig: RpConfig
}): Promise<WalletRegistrationOptions> {
  const issued = await input.challenges.issue({
    userId: input.userId,
    ceremony: "registration",
    ttlMs: REGISTRATION_TIMEOUT_MS,
    idForChallenge: (challenge) => recoveryRegistrationChallengeId(input.walletId, challenge),
  })
  return WalletRegistrationOptionsSchema.parse({
    challenge: issued.challenge,
    rp: { id: primaryRpId(input.rpConfig), name: input.rpConfig.rpName },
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
  })
}

export function challengeFromRegistration(clientDataJSON: string): string {
  const decoded: unknown = JSON.parse(Buffer.from(clientDataJSON, "base64url").toString("utf8"))
  if (decoded === null || typeof decoded !== "object" || !("challenge" in decoded)) {
    throw new RecoveryError("invalid_aad_hash")
  }
  const challenge = decoded.challenge
  if (typeof challenge !== "string") throw new RecoveryError("invalid_aad_hash")
  return challenge
}

export function recoveryRegistrationChallengeId(walletId: WalletId, challenge: string) {
  return ChallengeIdSchema.parse(
    `challenge_recovery_${encodeBytesToBase64Url(sha256(Buffer.from(`${walletId}\0${challenge}`))).slice(0, 43)}`,
  )
}

export function primaryRpId(rpConfig: RpConfig): string {
  const rpId = rpConfig.rpIds[0]
  if (rpId === undefined) throw new RecoveryError("recovery_conflict")
  return rpId
}
