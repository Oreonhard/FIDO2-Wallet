import type { Kysely } from "kysely"
import type { UserId } from "../../../../packages/protocol/src/ids.ts"
import { UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { type AuthSessionId, DatabaseIdSchemas } from "../db/ids.ts"
import type { Database } from "../db/schema.ts"

export type StoredAuthSession = {
  readonly id: AuthSessionId
  readonly userId: UserId
  readonly expiresAt: Date
}

export type ResolveStoredAuthSessionResult =
  | { readonly kind: "authenticated"; readonly session: StoredAuthSession }
  | { readonly kind: "expired" }
  | { readonly kind: "revoked" }
  | { readonly kind: "invalid" }

export class AuthSessionsRepository {
  readonly #database: Kysely<Database>

  constructor(database: Kysely<Database>) {
    this.#database = database
  }

  async create(input: {
    readonly id: AuthSessionId
    readonly userId: UserId
    readonly tokenHash: Uint8Array
    readonly expiresAt: Date
    readonly createdAt: Date
  }): Promise<boolean> {
    const inserted = await this.#database
      .insertInto("auth_sessions")
      .values({
        id: input.id,
        user_id: input.userId,
        token_hash: input.tokenHash,
        expires_at: input.expiresAt,
        created_at: input.createdAt,
        revoked_at: null,
      })
      .onConflict((conflict) => conflict.column("id").doNothing())
      .returning("id")
      .executeTakeFirst()
    return inserted !== undefined
  }

  async revoke(userId: UserId, sessionId: AuthSessionId, revokedAt: Date): Promise<boolean> {
    const updated = await this.#database
      .updateTable("auth_sessions")
      .set({ revoked_at: revokedAt })
      .where("id", "=", sessionId)
      .where("user_id", "=", userId)
      .where("revoked_at", "is", null)
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }

  async resolve(tokenHash: Uint8Array, now: Date): Promise<ResolveStoredAuthSessionResult> {
    const row = await this.#database
      .selectFrom("auth_sessions")
      .select(["id", "user_id", "expires_at", "revoked_at"])
      .where("token_hash", "=", tokenHash)
      .executeTakeFirst()
    if (row === undefined) return { kind: "invalid" }
    if (row.revoked_at !== null) return { kind: "revoked" }
    if (row.expires_at <= now) return { kind: "expired" }
    return {
      kind: "authenticated",
      session: {
        id: DatabaseIdSchemas.authSession.parse(row.id),
        userId: UserIdSchema.parse(row.user_id),
        expiresAt: row.expires_at,
      },
    }
  }
}
