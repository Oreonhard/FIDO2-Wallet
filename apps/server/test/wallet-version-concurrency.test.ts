import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { type WalletId, WalletIdSchema } from "../../../packages/protocol/src/ids.ts"
import type { Database } from "../src/db/schema.ts"
import { WalletVersionConflictError } from "../src/errors/wallet-version-conflict.ts"
import { WalletsRepository } from "../src/repositories/wallets-repository.ts"
import { WalletVersionService } from "../src/services/wallet-version-service.ts"
import { prepareSelfTestPassedWallet } from "./helpers/wallet-completion-postgres-rollback-fixture.ts"
import {
  ALICE,
  DEK,
  HASH_32,
  NONCE_12,
  SECOND_WALLET,
  seedUsers,
  seedWallet,
  WALLET,
} from "./repositories/repository-fixtures.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "./schema/postgres-test-harness.ts"

let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
  await seedUsers(database)
  await seedWallet(database, WALLET)
  await seedWallet(database, SECOND_WALLET)
})

afterAll(async () => {
  await fixture?.cleanup()
})

describe("wallet-version-concurrency", () => {
  it("Given wallet version one When one update commits and a stale update replays Then stale_state is rejected", async () => {
    const service = new WalletVersionService(new WalletsRepository(database))
    const first = walletUpdate(WALLET, "encrypted-v2")
    const replay = walletUpdate(WALLET, "stale-replay")

    const committed = await service.updateCiphertext(first)
    await expect(service.updateCiphertext(replay)).rejects.toEqual(
      expect.objectContaining({ code: "stale_state", currentWalletVersion: 2 }),
    )
    const stored = await new WalletsRepository(database).findById(ALICE, WALLET)

    expect(committed).toEqual({ walletVersion: 2 })
    expect(stored).toMatchObject({ walletVersion: 2, encryptedBlob: "encrypted-v2" })
  })

  it("Given two concurrent expectedVersion updates When both race Then exactly one loser receives stale_state", async () => {
    const service = new WalletVersionService(new WalletsRepository(database))

    const results = await Promise.allSettled([
      service.updateCiphertext(walletUpdate(SECOND_WALLET, "concurrent-a")),
      service.updateCiphertext(walletUpdate(SECOND_WALLET, "concurrent-b")),
    ])
    const stored = await new WalletsRepository(database).findById(ALICE, SECOND_WALLET)

    const fulfilled = results.filter(
      (result): result is PromiseFulfilledResult<{ readonly walletVersion: number }> =>
        result.status === "fulfilled",
    )
    const rejected = results.filter(
      (result): result is PromiseRejectedResult => result.status === "rejected",
    )
    expect(fulfilled).toEqual([{ status: "fulfilled", value: { walletVersion: 2 } }])
    expect(rejected).toHaveLength(1)
    expect(rejected[0]?.reason).toBeInstanceOf(WalletVersionConflictError)
    expect(rejected[0]?.reason).toEqual(expect.objectContaining({ code: "stale_state" }))
    expect(stored?.walletVersion).toBe(2)
    expect(["concurrent-a", "concurrent-b"]).toContain(stored?.encryptedBlob)
  })

  it("Given an actual complete route sees a stale wallet row When complete runs Then it returns the typed version conflict", async () => {
    const prepared = await prepareSelfTestPassedWallet(database)
    try {
      await database
        .updateTable("wallets")
        .set({ wallet_version: 2 })
        .where("id", "=", prepared.walletId)
        .execute()

      const response = await prepared.app.inject({
        method: "POST",
        url: `/v1/wallets/${prepared.walletId}/complete`,
        headers: { authorization: `Bearer ${prepared.token}` },
        payload: prepared.payload,
      })

      expect(response.statusCode).toBe(409)
      expect(response.json()).toMatchObject({
        error: { code: "stale_state", message: "stale_state" },
      })
    } finally {
      await prepared.app.close()
    }
  })

  it("Given a rotation-shaped wallet update carries stale context When repository CAS runs Then stale_state rejects it", async () => {
    const walletId = WalletIdSchema.parse("wallet_rotation_stale")
    const service = new WalletVersionService(new WalletsRepository(database))
    await seedWallet(database, walletId)
    await service.updateCiphertext(walletUpdate(walletId, "rotation-base"))

    await expect(
      service.updateCiphertext({
        ...walletUpdate(walletId, "rotation-stale"),
        operation: "rotation",
        ciphertext: {
          ...walletUpdate(walletId, "rotation-stale").ciphertext,
          dekId: DEK,
        },
      }),
    ).rejects.toEqual(
      expect.objectContaining({
        code: "stale_state",
        expectedWalletVersion: 1,
        currentWalletVersion: 2,
      }),
    )
  })
})

function walletUpdate(walletId: WalletId, encryptedBlob: string) {
  return {
    operation: "rotation" as const,
    userId: ALICE,
    walletId,
    expectedWalletVersion: 1,
    ciphertext: {
      encryptedBlob,
      encryptedBlobNonce: NONCE_12,
      encryptedBlobAadHash: HASH_32,
      blobVersion: 1,
      aeadAlg: "AES-GCM-256" as const,
      dekId: DEK,
    },
    status: "active" as const,
  }
}
