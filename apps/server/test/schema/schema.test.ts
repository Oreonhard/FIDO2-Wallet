import path from "node:path"
import { fileURLToPath } from "node:url"
import type { Kysely } from "kysely"
import { sql } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import {
  assertDatabaseHasNoForbiddenColumns,
  ForbiddenDatabaseColumnError,
} from "../../src/db/forbidden-columns.ts"
import { createMigrator } from "../../src/db/migrator.ts"
import type { Database } from "../../src/db/schema.ts"
import { createMigratedTestDatabase, type MigratedTestDatabase } from "./postgres-test-harness.ts"

const EXPECTED_TABLES = [
  "audit_events",
  "auth_sessions",
  "device_pairing_sessions",
  "users",
  "wallet_key_wrappings",
  "wallet_recovery_wrappings",
  "wallets",
  "webauthn_challenges",
  "webauthn_credentials",
] as const

const EXPECTED_INDEXES = [
  "auth_sessions_expires_at_idx",
  "auth_sessions_token_hash_unique",
  "wallet_key_wrappings_one_active",
  "wallet_recovery_wrappings_one_active",
  "webauthn_challenges_expires_at_idx",
] as const

const EXPECTED_CONSTRAINTS = [
  "audit_events_wallet_owner_fk",
  "auth_sessions_expiry_after_creation",
  "device_pairing_sessions_new_credential_owner_fk",
  "device_pairing_sessions_wallet_owner_fk",
  "wallet_key_wrappings_wallet_owner_fk",
  "wallet_key_wrappings_wallet_version_positive",
  "wallet_key_wrappings_wrapping_version_positive",
  "wallet_recovery_wallet_version_positive",
  "wallet_recovery_wrapping_version_positive",
  "wallet_recovery_wrappings_wallet_owner_fk",
  "wallets_wallet_version_positive",
  "webauthn_challenges_short_lived",
] as const

let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
})

afterAll(async () => {
  await fixture?.cleanup()
})

describe("schema PostgreSQL migration", () => {
  it("Given an empty PostgreSQL 16 schema When migrations apply Then all nine storage tables and required indexes exist", async () => {
    // Given
    const schemaName = fixture?.schemaName
    if (schemaName === undefined) throw new TypeError("test database was not initialized")

    // When
    const tables = await sql<{ readonly table_name: string }>`
      select table_name
      from information_schema.tables
      where table_schema = ${schemaName}
        and table_name not like 'kysely_%'
      order by table_name
    `.execute(database)
    const indexes = await sql<{ readonly indexname: string }>`
      select indexname
      from pg_indexes
      where schemaname = ${schemaName}
        and indexname = any(${sql.val([...EXPECTED_INDEXES])}::text[])
      order by indexname
    `.execute(database)
    const constraints = await sql<{ readonly conname: string }>`
      select conname
      from pg_constraint
      where connamespace = ${schemaName}::regnamespace
        and conname = any(${sql.val([...EXPECTED_CONSTRAINTS])}::text[])
      order by conname
    `.execute(database)

    // Then
    expect(tables.rows.map((row) => row.table_name)).toEqual(EXPECTED_TABLES)
    expect(indexes.rows.map((row) => row.indexname)).toEqual(EXPECTED_INDEXES)
    expect(constraints.rows.map((row) => row.conname)).toEqual(EXPECTED_CONSTRAINTS)
    await expect(assertDatabaseHasNoForbiddenColumns(database, schemaName)).resolves.toBeUndefined()
  })

  it("Given a forbidden alias injected into a real table When the database schema is audited Then the column is rejected", async () => {
    // Given
    await sql`alter table wallets add column "Prf_Output" text`.execute(database)

    // When
    const schemaName = fixture?.schemaName
    if (schemaName === undefined) throw new TypeError("test database was not initialized")
    try {
      const audit = assertDatabaseHasNoForbiddenColumns(database, schemaName)

      // Then
      await expect(audit).rejects.toBeInstanceOf(ForbiddenDatabaseColumnError)
    } finally {
      await sql`alter table wallets drop column "Prf_Output"`.execute(database)
    }
  })

  it("Given all migrations applied When they roll back and reapply Then the schema returns to the same table set", async () => {
    // Given
    const migrationFolder = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../../migrations",
    )
    const schemaName = fixture?.schemaName
    if (schemaName === undefined) throw new TypeError("test database was not initialized")
    const migrator = createMigrator(database, migrationFolder, schemaName)

    // When
    const down = await migrator.migrateTo({ __noMigrations__: true })
    const up = await migrator.migrateToLatest()
    const tables = await sql<{ readonly table_name: string }>`
      select table_name
      from information_schema.tables
      where table_schema = ${schemaName}
        and table_name not like 'kysely_%'
      order by table_name
    `.execute(database)

    // Then
    expect(down.error).toBeUndefined()
    expect(up.error).toBeUndefined()
    expect(tables.rows.map((row) => row.table_name)).toEqual(EXPECTED_TABLES)
  })
})
