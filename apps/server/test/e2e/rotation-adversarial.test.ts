import type { Kysely } from "kysely"
import { sql } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import type { Database } from "../../src/db/schema.ts"
import {
  createTodo15App,
  HASH_32,
  lifecycleSnapshot,
  TODO15_NEW_DEK,
  TODO15_OTHER_CREDENTIAL,
  TODO15_WALLET,
} from "../helpers/todo15-lifecycle-fixture.ts"
import {
  recoveryRotationPayload,
  rotationRequest,
  seedTodo15Wallet,
} from "../helpers/todo15-lifecycle-seed.ts"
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

describe("Todo15 rotation adversarial cases", () => {
  it("Given a native-compatible active recovery wrapping When rotation completes Then server persists it", async () => {
    await seedTodo15Wallet(database, { secondCredential: true, recovery: true })
    const app = await createTodo15App(database)
    const request = rotationRequest()
    try {
      const response = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/rotation/complete`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: { ...request, activeRecoveryWrappings: [recoveryRotationPayload()] },
      })

      expect(response.statusCode).toBe(200)
      expect(await lifecycleSnapshot(database)).toMatchObject({
        wallet: { wallet_version: 2, dek_id: TODO15_NEW_DEK },
        activeRecovery: [{ recovery_key_id: "recovery_todo15", active: true }],
      })
    } finally {
      await app.app.close()
    }
  })

  it("Given partial failure When rotation complete runs Then all state rolls back", async () => {
    await seedTodo15Wallet(database, { secondCredential: true, recovery: true })
    const app = await createTodo15App(database)
    const before = await lifecycleSnapshot(database)
    await installRotationInsertFailure(database)
    try {
      const failed = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/rotation/complete`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: rotationRequest(),
      })

      expect(failed.statusCode).toBe(500)
      await expect(lifecycleSnapshot(database)).resolves.toEqual(before)
    } finally {
      await dropRotationInsertFailure(database)
      await app.app.close()
    }
  })

  it("Given duplicate supplied key wrappings When rotation completes Then HTTP 409 rejects without state changes", async () => {
    await seedTodo15Wallet(database, { secondCredential: true, recovery: true })
    const app = await createTodo15App(database)
    const before = await lifecycleSnapshot(database)
    const request = rotationRequest()
    try {
      const response = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/rotation/complete`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: {
          ...request,
          activeKeyWrappings: [request.activeKeyWrappings[0], request.activeKeyWrappings[0]],
        },
      })

      expect(response.statusCode).toBe(409)
      expect(response.json()).toMatchObject({ error: { code: "rotation_conflict" } })
      await expect(lifecycleSnapshot(database)).resolves.toEqual(before)
    } finally {
      await app.app.close()
    }
  })

  it("Given forbidden DEK plaintext input When rotation completes Then HTTP 400 rejects at the protocol boundary", async () => {
    await seedTodo15Wallet(database, { secondCredential: true, recovery: false })
    const app = await createTodo15App(database)
    try {
      const response = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/rotation/complete`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: { ...rotationRequest(), metadata: { walletDEK: "raw-dek" } },
      })

      expect(response.statusCode).toBe(400)
      expect(response.json()).toEqual({
        error: { code: "forbidden_server_secret", message: "Request payload is invalid" },
      })
      expect(response.body).not.toContain("raw-dek")
    } finally {
      await app.app.close()
    }
  })

  it.each([
    ["kdfInfo", { kdfInfo: "wallet-recovery:v1:tampered" }],
    ["kdfSalt", { kdfSalt: HASH_32 }],
    ["wrappedDEKAad", { wrappedDEKAad: HASH_32 }],
  ] as const)("Given an active recovery wrapping When rotation complete mutates recovery %s Then HTTP 400 rejects without state changes", async (_label, mutation) => {
    await seedTodo15Wallet(database, { secondCredential: true, recovery: true })
    const app = await createTodo15App(database)
    const before = await lifecycleSnapshot(database)
    const request = rotationRequest()
    try {
      const response = await app.app.inject({
        method: "POST",
        url: `/v1/wallets/${TODO15_WALLET}/rotation/complete`,
        headers: { authorization: `Bearer ${app.token}` },
        payload: {
          ...request,
          activeRecoveryWrappings: [{ ...recoveryRotationPayload(), ...mutation }],
        },
      })

      const after = await lifecycleSnapshot(database)
      expect({ statusCode: response.statusCode, after }).toEqual({
        statusCode: 400,
        after: before,
      })
      expect(response.json()).toMatchObject({ error: { code: "invalid_aad_hash" } })
    } finally {
      await app.app.close()
    }
  })

  it("Given two concurrent rotation completions When both use version one Then exactly one wins", async () => {
    await seedTodo15Wallet(database, { secondCredential: true, recovery: false })
    const app = await createTodo15App(database)
    try {
      const requests = [rotationRequest(), rotationRequest()] as const
      const responses = await Promise.all(
        requests.map((payload) =>
          app.app.inject({
            method: "POST",
            url: `/v1/wallets/${TODO15_WALLET}/rotation/complete`,
            headers: { authorization: `Bearer ${app.token}` },
            payload,
          }),
        ),
      )
      const snapshot = await lifecycleSnapshot(database)

      expect(responses.map((response) => response.statusCode).sort()).toEqual([200, 409])
      expect(snapshot.wallet).toMatchObject({ wallet_version: 2, dek_id: TODO15_NEW_DEK })
      expect(snapshot.activeKeys).toEqual([
        { credential_id: TODO15_OTHER_CREDENTIAL, dek_id: TODO15_NEW_DEK, active: true },
      ])
    } finally {
      await app.app.close()
    }
  })
})

async function installRotationInsertFailure(database: Kysely<Database>): Promise<void> {
  await sql`
    create function todo15_fail_key_wrapping_insert()
    returns trigger language plpgsql as $function$
    begin
      if new.dek_id = 'dek_todo15_new' then
        raise exception 'todo15_rotation_late_write_sentinel' using errcode = 'P0001';
      end if;
      return new;
    end;
    $function$
  `.execute(database)
  await sql`
    create trigger todo15_fail_key_wrapping_insert
    before insert on wallet_key_wrappings
    for each row execute function todo15_fail_key_wrapping_insert()
  `.execute(database)
}

async function dropRotationInsertFailure(database: Kysely<Database>): Promise<void> {
  await sql`drop trigger if exists todo15_fail_key_wrapping_insert on wallet_key_wrappings`.execute(
    database,
  )
  await sql`drop function if exists todo15_fail_key_wrapping_insert()`.execute(database)
}
