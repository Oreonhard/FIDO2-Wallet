import type { ChallengeId, UserId } from "../../../../packages/protocol/src/ids.ts"

export type WebAuthnCeremony = "registration" | "authentication"

export type StoredWebAuthnChallenge = {
  readonly id: ChallengeId
  readonly challenge: string
  readonly userId: UserId
  readonly ceremony: WebAuthnCeremony
  readonly expiresAtMs: number
  readonly consumedAtMs: number | null
}

export type ConsumeWebAuthnChallengeInput = {
  readonly challengeId: ChallengeId
  readonly userId: UserId
  readonly ceremony: WebAuthnCeremony
  readonly nowMs: number
}

export type ConsumeWebAuthnChallengeResult =
  | { readonly kind: "consumed"; readonly challenge: string }
  | {
      readonly kind:
        | "not_found"
        | "already_consumed"
        | "expired"
        | "user_mismatch"
        | "ceremony_mismatch"
    }

export interface WebAuthnChallengesRepository {
  insert(challenge: StoredWebAuthnChallenge): Promise<boolean>
  consume(input: ConsumeWebAuthnChallengeInput): Promise<ConsumeWebAuthnChallengeResult>
  purgeExpired(nowMs: number): Promise<number>
}

export class InMemoryWebAuthnChallengesRepository implements WebAuthnChallengesRepository {
  readonly #challenges = new Map<ChallengeId, StoredWebAuthnChallenge>()

  async insert(challenge: StoredWebAuthnChallenge): Promise<boolean> {
    if (this.#challenges.has(challenge.id)) return false
    this.#challenges.set(challenge.id, challenge)
    return true
  }

  async consume(input: ConsumeWebAuthnChallengeInput): Promise<ConsumeWebAuthnChallengeResult> {
    const stored = this.#challenges.get(input.challengeId)
    if (stored === undefined) return { kind: "not_found" }
    if (stored.consumedAtMs !== null) return { kind: "already_consumed" }
    if (stored.expiresAtMs <= input.nowMs) return { kind: "expired" }
    if (stored.userId !== input.userId) return { kind: "user_mismatch" }
    if (stored.ceremony !== input.ceremony) return { kind: "ceremony_mismatch" }

    this.#challenges.set(stored.id, { ...stored, consumedAtMs: input.nowMs })
    return { kind: "consumed", challenge: stored.challenge }
  }

  snapshotForTransaction(): ReadonlyMap<ChallengeId, StoredWebAuthnChallenge> {
    return new Map(this.#challenges)
  }

  restoreForTransaction(snapshot: ReadonlyMap<ChallengeId, StoredWebAuthnChallenge>): void {
    this.#challenges.clear()
    for (const [id, challenge] of snapshot) this.#challenges.set(id, challenge)
  }

  async purgeExpired(nowMs: number): Promise<number> {
    let deleted = 0
    for (const [id, challenge] of this.#challenges) {
      if (challenge.expiresAtMs <= nowMs) {
        this.#challenges.delete(id)
        deleted += 1
      }
    }
    return deleted
  }
}
