import type { Kysely, Transaction } from "kysely"
import type { Database } from "../db/schema.ts"
import type {
  ConsumeWebAuthnChallengeInput,
  ConsumeWebAuthnChallengeResult,
  StoredWebAuthnChallenge,
  WebAuthnChallengesRepository,
} from "./webauthn-challenges-repository.ts"

export class PostgresWebAuthnChallengesRepository implements WebAuthnChallengesRepository {
  readonly #database: Kysely<Database> | Transaction<Database>
  readonly #nowMs: () => number

  constructor(database: Kysely<Database> | Transaction<Database>, nowMs: () => number = Date.now) {
    this.#database = database
    this.#nowMs = nowMs
  }

  async insert(challenge: StoredWebAuthnChallenge): Promise<boolean> {
    const inserted = await this.#database
      .insertInto("webauthn_challenges")
      .values({
        id: challenge.id,
        user_id: challenge.userId,
        challenge: challenge.challenge,
        ceremony: challenge.ceremony,
        expires_at: new Date(challenge.expiresAtMs),
        consumed_at: challenge.consumedAtMs === null ? null : new Date(challenge.consumedAtMs),
        created_at: new Date(this.#nowMs()),
      })
      .onConflict((conflict) => conflict.doNothing())
      .returning("id")
      .executeTakeFirst()
    return inserted !== undefined
  }

  async consume(input: ConsumeWebAuthnChallengeInput): Promise<ConsumeWebAuthnChallengeResult> {
    const consumed = await this.#database
      .updateTable("webauthn_challenges")
      .set({ consumed_at: new Date(input.nowMs) })
      .where("id", "=", input.challengeId)
      .where("user_id", "=", input.userId)
      .where("ceremony", "=", input.ceremony)
      .where("consumed_at", "is", null)
      .where("expires_at", ">", new Date(input.nowMs))
      .returning("challenge")
      .executeTakeFirst()
    if (consumed !== undefined) return { kind: "consumed", challenge: consumed.challenge }

    const row = await this.#database
      .selectFrom("webauthn_challenges")
      .select(["user_id", "ceremony", "expires_at", "consumed_at"])
      .where("id", "=", input.challengeId)
      .executeTakeFirst()
    if (row === undefined) return { kind: "not_found" }
    if (row.consumed_at !== null) return { kind: "already_consumed" }
    if (row.expires_at <= new Date(input.nowMs)) return { kind: "expired" }
    if (row.user_id !== input.userId) return { kind: "user_mismatch" }
    if (row.ceremony !== input.ceremony) return { kind: "ceremony_mismatch" }
    return { kind: "not_found" }
  }

  async purgeExpired(nowMs: number): Promise<number> {
    const result = await this.#database
      .deleteFrom("webauthn_challenges")
      .where("expires_at", "<=", new Date(nowMs))
      .executeTakeFirst()
    return Number(result.numDeletedRows)
  }
}
