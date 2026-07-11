import { describe, expect, it } from "vitest"
import { createDatabase, DatabaseConfigurationError } from "../../src/db/database.ts"

describe("schema database configuration boundary", () => {
  it.each([
    "not-a-url",
    "https://db.example.test/database",
    "postgresql:///missing-host",
  ])("Given malformed database URL %s When configuration is parsed Then connection creation fails without echoing it", (connectionString) => {
    // Given
    const create = () => createDatabase({ connectionString })

    // When
    let error: unknown
    try {
      create()
    } catch (caught) {
      if (!(caught instanceof Error)) throw caught
      error = caught
    }

    // Then
    expect(error).toBeInstanceOf(DatabaseConfigurationError)
    expect(String(error)).not.toContain(connectionString)
  })

  it("Given a schema name containing SQL syntax When configuration is parsed Then it is rejected before connection", () => {
    // Given
    const config = {
      connectionString: "postgresql://user:password@127.0.0.1/database",
      schemaName: "public;drop_schema",
    } as const

    // When
    const create = () => createDatabase(config)

    // Then
    expect(create).toThrow(DatabaseConfigurationError)
  })
})
