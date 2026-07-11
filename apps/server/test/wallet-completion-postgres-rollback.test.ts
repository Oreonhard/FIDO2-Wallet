import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import type { Database } from "../src/db/schema.ts"
import {
  completionRollbackSnapshot,
  dropKeyWrappingInsertFailure,
  installKeyWrappingInsertFailure,
  prepareSelfTestPassedWallet,
} from "./helpers/wallet-completion-postgres-rollback-fixture.ts"
import { seedUsers } from "./repositories/repository-fixtures.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "./schema/postgres-test-harness.ts"

const GENERIC_500_CONTRACT = {
  error: { code: "internal_server_error", message: "Internal server error" },
} as const
const RAW_ERROR_LEAK_PATTERN =
  /P0001|SQLSTATE|todo8_postgres_late_write_sentinel|constraint|table|wallets|wallet_key_wrappings|credential_key_wrappings/iu

let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
  await seedUsers(database)
})

afterAll(async () => {
  await fixture?.cleanup()
})

describe("wallet completion postgres rollback", () => {
  it("Given a late PostgreSQL P0001 during key wrapping insert When complete runs Then wallet activation and blob write roll back", async () => {
    // Given
    const prepared = await prepareSelfTestPassedWallet(database)
    const before = await completionRollbackSnapshot(database, prepared)
    await installKeyWrappingInsertFailure(database)

    try {
      // When
      const failed = await prepared.app.inject({
        method: "POST",
        url: `/v1/wallets/${prepared.walletId}/complete`,
        headers: { authorization: `Bearer ${prepared.token}` },
        payload: prepared.payload,
      })

      // Then
      expect(failed.statusCode).toBe(500)
      expect(failed.json()).toEqual(GENERIC_500_CONTRACT)
      expect(failed.body).not.toMatch(RAW_ERROR_LEAK_PATTERN)
      await expect(completionRollbackSnapshot(database, prepared)).resolves.toEqual(before)

      await dropKeyWrappingInsertFailure(database)
      const recovered = await prepared.app.inject({
        method: "POST",
        url: `/v1/wallets/${prepared.walletId}/complete`,
        headers: { authorization: `Bearer ${prepared.token}` },
        payload: prepared.payload,
      })
      expect(recovered.statusCode).toBe(200)

      const duplicate = await prepared.app.inject({
        method: "POST",
        url: `/v1/wallets/${prepared.walletId}/complete`,
        headers: { authorization: `Bearer ${prepared.token}` },
        payload: prepared.payload,
      })
      expect(duplicate.statusCode).toBe(409)
      expect(duplicate.json()).toMatchObject({ error: { code: "wallet_already_completed" } })
    } finally {
      await dropKeyWrappingInsertFailure(database)
      await prepared.app.close()
    }
  })
})
