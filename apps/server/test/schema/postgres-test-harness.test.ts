import { sql } from "kysely"
import { describe, expect, it } from "vitest"
import { createMigratedTestDatabase, type MigratedTestDatabase } from "./postgres-test-harness.ts"

type ConnectionState = {
  readonly canReadStats: boolean
  readonly canUseSiblingSchema: boolean
  readonly currentRole: string
  readonly searchPath: string
  readonly sessionRole: string
}

async function readConnectionState(
  fixture: MigratedTestDatabase,
  siblingSchema: string,
): Promise<ConnectionState> {
  const query = await sql<{
    readonly can_read_stats: boolean
    readonly can_use_sibling_schema: boolean
    readonly current_role: string
    readonly search_path: string
    readonly session_role: string
  }>`
    select
      pg_has_role(current_user, 'pg_read_all_stats', 'member') as can_read_stats,
      has_schema_privilege(${siblingSchema}, 'USAGE') as can_use_sibling_schema,
      current_user as current_role,
      current_setting('search_path') as search_path,
      session_user as session_role
  `.execute(fixture.database)
  const result = query.rows[0]
  if (result === undefined) throw new TypeError("Expected PostgreSQL connection state")
  return {
    canReadStats: result.can_read_stats,
    canUseSiblingSchema: result.can_use_sibling_schema,
    currentRole: result.current_role,
    searchPath: result.search_path,
    sessionRole: result.session_role,
  }
}

describe("PostgreSQL test harness", () => {
  it("Given sibling schemas When migration metadata is read Then each connection can use only its owned schema", async () => {
    const first = await createMigratedTestDatabase()
    let second: MigratedTestDatabase | undefined
    try {
      second = await createMigratedTestDatabase()

      const firstState = await readConnectionState(first, second.schemaName)
      const secondState = await readConnectionState(second, first.schemaName)

      expect(firstState).toEqual({
        canReadStats: true,
        canUseSiblingSchema: false,
        currentRole: first.schemaName,
        searchPath: first.schemaName,
        sessionRole: secondState.sessionRole,
      })
      expect(secondState).toEqual({
        canReadStats: true,
        canUseSiblingSchema: false,
        currentRole: second.schemaName,
        searchPath: second.schemaName,
        sessionRole: firstState.sessionRole,
      })
    } finally {
      await second?.cleanup()
      await first.cleanup()
    }
  })

  it("Given one fixture When cleanup is concurrent and repeated Then one teardown is shared", async () => {
    const fixture = await createMigratedTestDatabase()

    const firstCleanup = fixture.cleanup()
    const concurrentCleanup = fixture.cleanup()

    expect(concurrentCleanup).toBe(firstCleanup)
    await Promise.all([firstCleanup, concurrentCleanup])
    expect(fixture.cleanup()).toBe(firstCleanup)
  })
})
