import type { Kysely } from "kysely"
import { sql } from "kysely"
import type { Database } from "../../src/db/schema.ts"

const BARRIER_CONFIG = {
  key: {
    functionName: "task04_key_insert_barrier",
    lockKey: 44_041,
    tableName: "wallet_key_wrappings",
    triggerName: "task04_key_insert_barrier_trigger",
  },
  recovery: {
    functionName: "task04_recovery_insert_barrier",
    lockKey: 44_042,
    tableName: "wallet_recovery_wrappings",
    triggerName: "task04_recovery_insert_barrier_trigger",
  },
} as const

type InsertBarrierKind = keyof typeof BARRIER_CONFIG
type WalletRowLockBlocker = InsertBarrierKind | "wallet_update"

const BLOCKER_QUERY_PATTERNS: Record<WalletRowLockBlocker, string> = {
  key: "%wallet_key_wrappings%",
  recovery: "%wallet_recovery_wrappings%",
  wallet_update: '%update "wallets"%',
}

export class InsertBarrierTimeoutError extends Error {
  readonly name = "InsertBarrierTimeoutError"
  readonly kind: InsertBarrierKind

  constructor(kind: InsertBarrierKind) {
    super(`PostgreSQL ${kind} insert did not reach the advisory-lock barrier`)
    this.kind = kind
  }
}

export type PostgresInsertBarrier = {
  readonly waitUntilBlocked: () => Promise<void>
  readonly release: () => Promise<void>
  readonly cleanup: () => Promise<void>
}

export class WalletRowLockTimeoutError extends Error {
  readonly name = "WalletRowLockTimeoutError"

  constructor() {
    super("PostgreSQL operation did not reach the wallet row-lock wait")
  }
}

export async function waitUntilWalletRowLockBlocked(
  database: Kysely<Database>,
  blocker: WalletRowLockBlocker,
): Promise<void> {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    const result = await sql<{ readonly waiting: boolean }>`
      select exists (
        select 1
        from pg_stat_activity waiter
        join pg_stat_activity blocker
          on blocker.pid = any(pg_blocking_pids(waiter.pid))
        where waiter.datname = current_database()
          and waiter.wait_event_type = 'Lock'
          and coalesce(waiter.wait_event, '') <> 'advisory'
          and waiter.query ilike '%wallets%'
          and waiter.query ilike '%for update%'
          and blocker.wait_event = 'advisory'
          and blocker.query ilike ${BLOCKER_QUERY_PATTERNS[blocker]}
      ) as waiting
    `.execute(database)
    if (result.rows[0]?.waiting === true) return
    await new Promise<void>((resolve) => setImmediate(resolve))
  }
  throw new WalletRowLockTimeoutError()
}

export async function installPostgresInsertBarrier(
  database: Kysely<Database>,
  kind: InsertBarrierKind,
): Promise<PostgresInsertBarrier> {
  const config = BARRIER_CONFIG[kind]
  await sql`
    create function ${sql.id(config.functionName)}()
    returns trigger
    language plpgsql
    as $body$
    begin
      perform pg_advisory_xact_lock(${sql.lit(config.lockKey)});
      return new;
    end;
    $body$
  `.execute(database)
  await sql`
    create trigger ${sql.id(config.triggerName)}
    before insert on ${sql.id(config.tableName)}
    for each row execute function ${sql.id(config.functionName)}()
  `.execute(database)

  const ready = Promise.withResolvers<void>()
  const released = Promise.withResolvers<void>()
  const lockSession = database.connection().execute(async (connection) => {
    await sql`select pg_advisory_lock(${config.lockKey})`.execute(connection)
    ready.resolve()
    await released.promise
    await sql`select pg_advisory_unlock(${config.lockKey})`.execute(connection)
  })
  await ready.promise

  return {
    waitUntilBlocked: async () => {
      for (let attempt = 0; attempt < 500; attempt += 1) {
        const result = await sql<{ readonly waiting: boolean }>`
          select exists (
            select 1
            from pg_stat_activity
            where datname = current_database()
              and wait_event = 'advisory'
              and query like ${`%${config.tableName}%`}
          ) as waiting
        `.execute(database)
        if (result.rows[0]?.waiting === true) return
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      throw new InsertBarrierTimeoutError(kind)
    },
    release: async () => {
      released.resolve()
      await lockSession
    },
    cleanup: async () => {
      await sql`
        drop trigger ${sql.id(config.triggerName)} on ${sql.id(config.tableName)}
      `.execute(database)
      await sql`drop function ${sql.id(config.functionName)}()`.execute(database)
    },
  }
}
