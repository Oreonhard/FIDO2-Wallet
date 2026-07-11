import { types } from "node:util"
import type { Kysely } from "kysely"
import type { UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import { isForbiddenDatabaseIdentifier } from "../db/forbidden-columns.ts"
import type { AuditEventId } from "../db/ids.ts"
import type { Database } from "../db/schema.ts"

const MAX_AUDIT_DEPTH = 16
const MAX_AUDIT_NODES = 1_024

export type AuditJsonValue =
  | null
  | boolean
  | number
  | string
  | readonly AuditJsonValue[]
  | Readonly<{ readonly [key: string]: AuditJsonValue }>

type AuditParseBudget = {
  nodes: number
}

export class AuditMetadataRejectedError extends Error {
  readonly name = "AuditMetadataRejectedError"
  readonly code = "audit_metadata_rejected"

  constructor(options?: ErrorOptions) {
    super("Audit metadata contains unsupported or secret-bearing data", options)
  }
}

function parseAuditValue(value: unknown, depth: number, budget: AuditParseBudget): AuditJsonValue {
  budget.nodes += 1
  if (depth > MAX_AUDIT_DEPTH || budget.nodes > MAX_AUDIT_NODES) {
    throw new AuditMetadataRejectedError()
  }
  if (value === null || typeof value === "string" || typeof value === "boolean") return value
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new AuditMetadataRejectedError()
    return value
  }
  if (Array.isArray(value)) {
    return value.map((item) => parseAuditValue(item, depth + 1, budget))
  }
  if (typeof value !== "object" || types.isProxy(value)) {
    throw new AuditMetadataRejectedError()
  }
  return parseAuditObject(value, depth, budget)
}

function parseAuditObject(
  value: object,
  depth: number,
  budget: AuditParseBudget,
): Readonly<Record<string, AuditJsonValue>> {
  const prototype = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) {
    throw new AuditMetadataRejectedError()
  }
  if (Object.getOwnPropertySymbols(value).length > 0) throw new AuditMetadataRejectedError()

  const parsed: Record<string, AuditJsonValue> = {}
  for (const [key, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
    if (isForbiddenDatabaseIdentifier(key) || !("value" in descriptor)) {
      throw new AuditMetadataRejectedError()
    }
    parsed[key] = parseAuditValue(descriptor.value, depth + 1, budget)
  }
  return parsed
}

function parseAuditMetadata(value: unknown): Readonly<Record<string, AuditJsonValue>> {
  if (value === null || Array.isArray(value) || typeof value !== "object" || types.isProxy(value)) {
    throw new AuditMetadataRejectedError()
  }
  const budget = { nodes: 1 }
  return parseAuditObject(value, 0, budget)
}

export class AuditEventsRepository {
  readonly #database: Kysely<Database>

  constructor(database: Kysely<Database>) {
    this.#database = database
  }

  async append(input: {
    readonly id: AuditEventId
    readonly userId: UserId
    readonly walletId: WalletId | null
    readonly eventType: string
    readonly metadata: unknown
    readonly occurredAt: Date
  }): Promise<boolean> {
    const metadata = parseAuditMetadata(input.metadata)
    if (input.walletId !== null) {
      const owner = await this.#database
        .selectFrom("wallets")
        .select("id")
        .where("id", "=", input.walletId)
        .where("user_id", "=", input.userId)
        .executeTakeFirst()
      if (owner === undefined) return false
    }
    const inserted = await this.#database
      .insertInto("audit_events")
      .values({
        id: input.id,
        user_id: input.userId,
        wallet_id: input.walletId,
        event_type: input.eventType,
        event_data: JSON.stringify(metadata),
        occurred_at: input.occurredAt,
      })
      .onConflict((conflict) => conflict.column("id").doNothing())
      .returning("id")
      .executeTakeFirst()
    return inserted !== undefined
  }

  async countForWallet(userId: UserId, walletId: WalletId): Promise<number> {
    const row = await this.#database
      .selectFrom("audit_events")
      .select((expression) => expression.fn.countAll<number>().as("count"))
      .where("user_id", "=", userId)
      .where("wallet_id", "=", walletId)
      .executeTakeFirstOrThrow()
    return Number(row.count)
  }

  async existsForWallet(
    userId: UserId,
    walletId: WalletId,
    eventId: AuditEventId,
  ): Promise<boolean> {
    const row = await this.#database
      .selectFrom("audit_events")
      .select("id")
      .where("id", "=", eventId)
      .where("user_id", "=", userId)
      .where("wallet_id", "=", walletId)
      .executeTakeFirst()
    return row !== undefined
  }
}
