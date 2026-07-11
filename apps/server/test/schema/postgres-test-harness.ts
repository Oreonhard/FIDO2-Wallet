import { randomBytes } from "node:crypto"
import type { Kysely } from "kysely"
import { sql } from "kysely"
import { createDatabase } from "../../src/db/database.ts"
import { migrateToLatest } from "../../src/db/migrator.ts"
import type { Database } from "../../src/db/schema.ts"

const DEFAULT_TEST_DATABASE_URL = "postgresql://task04:task04@127.0.0.1:55432/prf_wallet_task04"

export type MigratedTestDatabase = {
  readonly database: Kysely<Database>
  readonly schemaName: string
  readonly cleanup: () => Promise<void>
}

async function createTestSchema(connectionString: string, schemaName: string): Promise<void> {
  const admin = createDatabase({ connectionString })
  try {
    await admin.transaction().execute(async (transaction) => {
      await sql`create role ${sql.id(schemaName)} nologin`.execute(transaction)
      await sql`grant ${sql.id(schemaName)} to current_user`.execute(transaction)
      await sql`grant pg_read_all_stats to ${sql.id(schemaName)}`.execute(transaction)
      await sql`create schema ${sql.id(schemaName)} authorization ${sql.id(schemaName)}`.execute(
        transaction,
      )
    })
  } finally {
    await admin.destroy()
  }
}

function schemaConnectionString(connectionString: string, schemaName: string): string {
  const url = new URL(connectionString)
  const existingOptions = url.searchParams.get("options")
  const fixtureOptions = `-c role=${schemaName} -c search_path=${schemaName}`
  url.searchParams.set(
    "options",
    existingOptions === null ? fixtureOptions : `${existingOptions} ${fixtureOptions}`,
  )
  return url.toString()
}

async function dropTestSchema(connectionString: string, schemaName: string): Promise<void> {
  const admin = createDatabase({ connectionString })
  try {
    await admin.transaction().execute(async (transaction) => {
      await sql`drop schema ${sql.id(schemaName)} cascade`.execute(transaction)
      await sql`drop role ${sql.id(schemaName)}`.execute(transaction)
    })
  } finally {
    await admin.destroy()
  }
}

export async function createMigratedTestDatabase(): Promise<MigratedTestDatabase> {
  const connectionString = process.env["TEST_DATABASE_URL"] ?? DEFAULT_TEST_DATABASE_URL
  const schemaName = `task04_${randomBytes(8).toString("hex")}`
  await createTestSchema(connectionString, schemaName)

  const database = createDatabase({
    connectionString: schemaConnectionString(connectionString, schemaName),
  })
  let cleanupPromise: Promise<void> | undefined
  const cleanup = (): Promise<void> => {
    cleanupPromise ??= database.destroy().then(() => dropTestSchema(connectionString, schemaName))
    return cleanupPromise
  }
  try {
    await migrateToLatest(database, schemaName)
  } catch (error) {
    await cleanup()
    throw error
  }

  return {
    database,
    schemaName,
    cleanup,
  }
}
