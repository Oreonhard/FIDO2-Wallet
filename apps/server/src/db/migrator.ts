import { promises as fs } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { FileMigrationProvider, type Kysely, Migrator } from "kysely"
import type { Database } from "./schema.ts"

const DEFAULT_MIGRATION_FOLDER = fileURLToPath(new URL("../../migrations/", import.meta.url))

export class MigrationExecutionError extends Error {
  readonly name = "MigrationExecutionError"

  constructor(options: ErrorOptions) {
    super("Database migration failed", options)
  }
}

export function createMigrator(
  database: Kysely<Database>,
  migrationFolder = DEFAULT_MIGRATION_FOLDER,
  migrationTableSchema?: string,
): Migrator {
  return new Migrator({
    db: database,
    provider: new FileMigrationProvider({ fs, path, migrationFolder }),
    ...(migrationTableSchema === undefined ? {} : { migrationTableSchema }),
  })
}

export async function migrateToLatest(
  database: Kysely<Database>,
  migrationTableSchema?: string,
): Promise<void> {
  const result = await createMigrator(
    database,
    DEFAULT_MIGRATION_FOLDER,
    migrationTableSchema,
  ).migrateToLatest()
  if (result.error !== undefined) throw new MigrationExecutionError({ cause: result.error })
}
