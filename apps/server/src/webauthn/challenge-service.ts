import { randomBytes } from "node:crypto"
import type { ChallengeId, UserId } from "../../../../packages/protocol/src/ids.ts"
import { ChallengeIdSchema } from "../../../../packages/protocol/src/ids.ts"
import type {
  WebAuthnCeremony,
  WebAuthnChallengesRepository,
} from "../repositories/webauthn-challenges-repository.ts"
import type { Clock } from "../time.ts"

const DEFAULT_CHALLENGE_TTL_MS = 120_000
const MAX_CHALLENGE_TTL_MS = 300_000

export type ChallengeErrorCode =
  | "challenge_not_found"
  | "challenge_reused"
  | "challenge_expired"
  | "challenge_user_mismatch"
  | "challenge_ceremony_mismatch"
  | "challenge_ttl_invalid"
  | "challenge_id_collision"

export class ChallengeError extends Error {
  readonly name = "ChallengeError"
  readonly code: ChallengeErrorCode

  constructor(code: ChallengeErrorCode) {
    super(messageForChallengeError(code))
    this.code = code
  }
}

export class ChallengeService {
  readonly #repository: WebAuthnChallengesRepository
  readonly #clock: Clock

  constructor(options: {
    readonly repository: WebAuthnChallengesRepository
    readonly clock: Clock
  }) {
    this.#repository = options.repository
    this.#clock = options.clock
  }

  async issue(input: {
    readonly userId: UserId
    readonly ceremony: WebAuthnCeremony
    readonly ttlMs?: number
    readonly id?: ChallengeId
    readonly idForChallenge?: (challenge: string) => ChallengeId
  }): Promise<{ readonly id: ChallengeId; readonly challenge: string }> {
    const ttlMs = input.ttlMs ?? DEFAULT_CHALLENGE_TTL_MS
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > MAX_CHALLENGE_TTL_MS) {
      throw new ChallengeError("challenge_ttl_invalid")
    }

    const challenge = randomBytes(32).toString("base64url")
    const id =
      input.id ??
      input.idForChallenge?.(challenge) ??
      ChallengeIdSchema.parse(`challenge_${randomBytes(18).toString("base64url")}`)
    const inserted = await this.#repository.insert({
      id,
      challenge,
      userId: input.userId,
      ceremony: input.ceremony,
      expiresAtMs: this.#clock.nowMs() + ttlMs,
      consumedAtMs: null,
    })
    if (!inserted) throw new ChallengeError("challenge_id_collision")
    return { id, challenge }
  }

  async consume(input: {
    readonly challengeId: ChallengeId
    readonly userId: UserId
    readonly ceremony: WebAuthnCeremony
  }): Promise<{ readonly challenge: string }> {
    const result = await this.#repository.consume({
      challengeId: input.challengeId,
      userId: input.userId,
      ceremony: input.ceremony,
      nowMs: this.#clock.nowMs(),
    })
    switch (result.kind) {
      case "consumed":
        return { challenge: result.challenge }
      case "not_found":
        throw new ChallengeError("challenge_not_found")
      case "already_consumed":
        throw new ChallengeError("challenge_reused")
      case "expired":
        throw new ChallengeError("challenge_expired")
      case "user_mismatch":
        throw new ChallengeError("challenge_user_mismatch")
      case "ceremony_mismatch":
        throw new ChallengeError("challenge_ceremony_mismatch")
      default:
        return assertNever(result)
    }
  }

  async purgeExpired(): Promise<number> {
    return this.#repository.purgeExpired(this.#clock.nowMs())
  }
}

function messageForChallengeError(code: ChallengeErrorCode): string {
  switch (code) {
    case "challenge_not_found":
      return "WebAuthn challenge was not found"
    case "challenge_reused":
      return "WebAuthn challenge was already used"
    case "challenge_expired":
      return "WebAuthn challenge has expired"
    case "challenge_user_mismatch":
      return "WebAuthn challenge belongs to another user"
    case "challenge_ceremony_mismatch":
      return "WebAuthn challenge belongs to another ceremony"
    case "challenge_ttl_invalid":
      return "WebAuthn challenge TTL is invalid"
    case "challenge_id_collision":
      return "WebAuthn challenge ID collision"
    default:
      return assertNever(code)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected challenge state: ${JSON.stringify(value)}`)
}
