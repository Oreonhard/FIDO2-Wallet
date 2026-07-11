import type { Kysely } from "kysely"
import { sql } from "kysely"
import type { Database } from "../../src/db/schema.ts"

const FUNCTION_NAME = "task04_wallet_update_barrier"
const LOCK_KEY = 44_043
const TRIGGER_NAME = "task04_wallet_update_barrier_trigger"

export class WalletUpdateBarrierTimeoutError extends Error {
  readonly name = "WalletUpdateBarrierTimeoutError"

  constructor() {
    super("PostgreSQL wallet update did not reach the advisory-lock barrier")
  }
}

export type PostgresWalletUpdateBarrier = {
  readonly waitUntilBlocked: () => Promise<void>
  readonly release: () => Promise<void>
  readonly cleanup: () => Promise<void>
}

export async function installPostgresWalletUpdateBarrier(
  database: Kysely<Database>,
): Promise<PostgresWalletUpdateBarrier> {
  await sql`
    create function ${sql.id(FUNCTION_NAME)}()
    returns trigger
    language plpgsql
    as $body$
    begin
      perform pg_advisory_xact_lock(${sql.lit(LOCK_KEY)});
      return new;
    end;
    $body$
  `.execute(database)
  await sql`
    create trigger ${sql.id(TRIGGER_NAME)}
    before update on wallets
    for each row execute function ${sql.id(FUNCTION_NAME)}()
  `.execute(database)

  const ready = Promise.withResolvers<void>()
  const released = Promise.withResolvers<void>()
  const lockSession = database.connection().execute(async (connection) => {
    await sql`select pg_advisory_lock(${LOCK_KEY})`.execute(connection)
    ready.resolve()
    await released.promise
    await sql`select pg_advisory_unlock(${LOCK_KEY})`.execute(connection)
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
              and query ilike '%wallets%'
          ) as waiting
        `.execute(database)
        if (result.rows[0]?.waiting === true) return
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      throw new WalletUpdateBarrierTimeoutError()
    },
    release: async () => {
      released.resolve()
      await lockSession
    },
    cleanup: async () => {
      await sql`drop trigger ${sql.id(TRIGGER_NAME)} on wallets`.execute(database)
      await sql`drop function ${sql.id(FUNCTION_NAME)}()`.execute(database)
    },
  }
}
