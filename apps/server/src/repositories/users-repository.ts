import type { Kysely } from "kysely"
import type { UserId } from "../../../../packages/protocol/src/ids.ts"
import { UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"

export type StoredUser = {
  readonly id: UserId
  readonly createdAt: Date
  readonly updatedAt: Date
}

export class UsersRepository {
  readonly #database: Kysely<Database>

  constructor(database: Kysely<Database>) {
    this.#database = database
  }

  async create(input: { readonly id: UserId }): Promise<boolean> {
    const inserted = await this.#database
      .insertInto("users")
      .values({ id: input.id })
      .onConflict((conflict) => conflict.column("id").doNothing())
      .returning("id")
      .executeTakeFirst()
    return inserted !== undefined
  }

  async findById(userId: UserId): Promise<StoredUser | undefined> {
    const row = await this.#database
      .selectFrom("users")
      .selectAll()
      .where("id", "=", userId)
      .executeTakeFirst()
    if (row === undefined) return undefined
    return {
      id: UserIdSchema.parse(row.id),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    }
  }
}
