import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import type { Database } from "../../src/db/schema.ts"
import {
  createTodo15App,
  invalidAssertionResponse,
  REVOCATION_LIMITATION,
  TODO15_CREDENTIAL,
  TODO15_OTHER_CREDENTIAL,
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

describe("Todo15 revoke happy path", () => {
  it("Given two active credentials When one is revoked Then unlock excludes it and verify returns typed 403", async () => {
    await seedTodo15Wallet(database, { secondCredential: true, recovery: false })
    const app = await createTodo15App(database)
    try {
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
      const verify = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/unlock/verify`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: {
          credentialId: TODO15_CREDENTIAL,
          assertionResponse: invalidAssertionResponse(),
        },
      })

      expect(revoked.statusCode).toBe(200)
      expect(revoked.json()).toEqual({
        revoked: true,
        credentialId: TODO15_CREDENTIAL,
        rotationRecommended: true,
        revocationLimitation: REVOCATION_LIMITATION,
      })
      expect(options.statusCode).toBe(200)
      expect(options.json().allowCredentials).toEqual([
        { type: "public-key", id: TODO15_OTHER_CREDENTIAL },
      ])
      expect(verify.statusCode).toBe(403)
      expect(verify.json()).toMatchObject({ error: { code: "credential_revoked" } })
    } finally {
      await app.app.close()
    }
  })
})
