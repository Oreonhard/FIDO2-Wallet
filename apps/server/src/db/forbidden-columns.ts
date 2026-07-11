import type { Kysely } from "kysely"
import { sql } from "kysely"
import type { Database } from "./schema.ts"

const FORBIDDEN_NORMALIZED_IDENTIFIERS = new Set([
  "prfoutput",
  "kek",
  "walletdek",
  "walletplaintext",
  "seed",
  "recoverysecret",
  "sharedsecret",
  "rawextensionresults",
])

export class ForbiddenDatabaseColumnError extends Error {
  readonly name = "ForbiddenDatabaseColumnError"
  readonly columns: readonly string[]

  constructor(columns: readonly string[]) {
    super("Database schema contains forbidden secret-bearing columns")
    this.columns = columns
  }
}

export function normalizeDatabaseIdentifier(value: string): string {
  return value.toLowerCase().replaceAll(/[^a-z0-9]/gu, "")
}

export function isForbiddenDatabaseIdentifier(value: string): boolean {
  return FORBIDDEN_NORMALIZED_IDENTIFIERS.has(normalizeDatabaseIdentifier(value))
}

export async function assertDatabaseHasNoForbiddenColumns(
  database: Kysely<Database>,
  schemaName: string,
): Promise<void> {
  const result = await sql<{ readonly table_name: string; readonly column_name: string }>`
    select table_name, column_name
    from information_schema.columns
    where table_schema = ${schemaName}
    order by table_name, ordinal_position
  `.execute(database)
  const columns = result.rows
    .filter((row) => isForbiddenDatabaseIdentifier(row.column_name))
    .map((row) => `${row.table_name}.${row.column_name}`)
  if (columns.length > 0) throw new ForbiddenDatabaseColumnError(columns)
}
