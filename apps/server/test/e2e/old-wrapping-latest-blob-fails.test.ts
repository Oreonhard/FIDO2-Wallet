import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import type { Database } from "../../src/db/schema.ts"
import {
  createTodo15App,
  lifecycleSnapshot,
  NEW_BLOB,
  TODO15_DEK,
  TODO15_NEW_DEK,
  TODO15_OTHER_CREDENTIAL,
  TODO15_WALLET,
} from "../helpers/todo15-lifecycle-fixture.ts"
import { rotationRequest, seedTodo15Wallet } from "../helpers/todo15-lifecycle-seed.ts"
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

describe("Todo15 old wrapping latest blob denial", () => {
  it("Given active old wrappings When rotation completes Then latest blob and only supplied wrappings remain active", async () => {
    await seedTodo15Wallet(database, { secondCredential: true, recovery: true })
    const app = await createTodo15App(database)
    try {
      const options = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/rotation/options`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: {},
      })
      const completed = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/rotation/complete`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: rotationRequest(),
      })
      const replay = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/rotation/complete`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: rotationRequest(),
      })
      const snapshot = await lifecycleSnapshot(database)

      expect(options.statusCode).toBe(200)
      expect(options.json()).toMatchObject({
        currentWalletVersion: 1,
        currentDekId: TODO15_DEK,
        encryptedWalletBlob: expect.any(String),
      })
      expect(JSON.stringify(options.json())).not.toMatch(/walletDEK|walletPlaintext|prfOutput/iu)
      expect(completed.statusCode).toBe(200)
      expect(completed.json()).toEqual({
        rotated: true,
        walletId: TODO15_WALLET,
        walletVersion: 2,
        dekId: TODO15_NEW_DEK,
      })
      expect(replay.statusCode).toBe(409)
      expect(snapshot.wallet).toMatchObject({
        wallet_version: 2,
        dek_id: TODO15_NEW_DEK,
        encrypted_blob: NEW_BLOB,
      })
      expect(snapshot.activeKeys).toEqual([
        { credential_id: TODO15_OTHER_CREDENTIAL, dek_id: TODO15_NEW_DEK, active: true },
      ])
      expect(snapshot.activeRecovery).toEqual([])
    } finally {
      await app.app.close()
    }
  })
})
