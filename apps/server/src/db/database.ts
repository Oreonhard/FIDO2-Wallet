import { Kysely, PostgresDialect } from "kysely"
import { Pool } from "pg"
import type { Database } from "./schema.ts"

const SCHEMA_NAME_PATTERN = /^[a-z][a-z0-9_]{0,62}$/u

export type DatabaseConnectionConfig = {
  readonly connectionString: string
  readonly schemaName?: string
}

export class DatabaseConfigurationError extends Error {
  readonly name = "DatabaseConfigurationError"
  readonly code: "database_url_invalid" | "database_schema_invalid"

  constructor(code: "database_url_invalid" | "database_schema_invalid", options?: ErrorOptions) {
    super(
      code === "database_url_invalid" ? "Database URL is invalid" : "Database schema is invalid",
      options,
    )
    this.code = code
  }
}

function parseConnectionString(value: string): string {
  try {
    const url = new URL(value)
    if (
      (url.protocol !== "postgres:" && url.protocol !== "postgresql:") ||
      url.hostname.length === 0 ||
      url.username.length === 0 ||
      url.pathname.length <= 1
    ) {
      throw new DatabaseConfigurationError("database_url_invalid")
    }
    return url.toString()
  } catch (error) {
    if (error instanceof DatabaseConfigurationError) throw error
    if (error instanceof TypeError) {
      throw new DatabaseConfigurationError("database_url_invalid", { cause: error })
    }
    throw error
  }
}

export function createDatabase(config: DatabaseConnectionConfig): Kysely<Database> {
  if (config.schemaName !== undefined && !SCHEMA_NAME_PATTERN.test(config.schemaName)) {
    throw new DatabaseConfigurationError("database_schema_invalid")
  }
  const connectionString = parseConnectionString(config.connectionString)
  const pool = new Pool({
    connectionString,
    max: 10,
    connectionTimeoutMillis: 5_000,
    idleTimeoutMillis: 10_000,
    application_name: "prf-wallet-server",
    ...(config.schemaName === undefined ? {} : { options: `-c search_path=${config.schemaName}` }),
  })
  return new Kysely<Database>({ dialect: new PostgresDialect({ pool }) })
}
