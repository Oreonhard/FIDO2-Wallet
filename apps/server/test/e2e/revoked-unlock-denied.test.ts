import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import type { Database } from "../../src/db/schema.ts"
import {
  createTodo15App,
  TODO15_CREDENTIAL,
  TODO15_WALLET,
} from "../helpers/todo15-lifecycle-fixture.ts"
import { seedTodo15Wallet } from "../helpers/todo15-lifecycle-seed.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "../schema/postgres-test-harness.ts"

let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
})

afterAll(async () => {
  await fixture?.cleanup()
})

describe("Todo15 revoked unlock denial", () => {
  it("Given the last credential or another user When revoke runs Then last credential disables unlock and cross-user fails closed", async () => {
    await seedTodo15Wallet(database, { secondCredential: false, recovery: false })
    const app = await createTodo15App(database)
    try {
      const crossUser = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/credentials/${TODO15_CREDENTIAL}/revoke`,
        headers: { authorization: `Bearer ${app.otherToken}` },
        payload: { reason: "device_lost", expectedWalletVersion: 1 },
      })
      const revoked = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/credentials/${TODO15_CREDENTIAL}/revoke`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: { reason: "device_lost", expectedWalletVersion: 1 },
      })
      const options = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/unlock/options`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: {},
      })

      expect(crossUser.statusCode).toBe(404)
      expect(revoked.statusCode).toBe(200)
      expect(options.statusCode).toBe(409)
      expect(options.json()).toMatchObject({ error: { code: "no_eligible_credentials" } })
    } finally {
      await app.app.close()
    }
  })
})
