import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import type { Database } from "../../src/db/schema.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "../schema/postgres-test-harness.ts"
import {
  ALICE,
  BOB,
  DEK,
  HASH_32,
  NONCE_12,
  seedUsers,
  seedWallet,
  WALLET,
} from "./repository-fixtures.ts"

let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
  await seedUsers(database)
  await seedWallet(database)
})

afterAll(async () => {
  await fixture?.cleanup()
})

describe("wallet optimistic concurrency and ownership", () => {
  it("Given wallet version one When two updates use the same expected version Then the stale write conflicts without partial mutation", async () => {
    // Given
    const wallets = new WalletsRepository(database)
    const update = {
      userId: ALICE,
      walletId: WALLET,
      expectedWalletVersion: 1,
      ciphertext: {
        encryptedBlob: "encrypted-v2",
        encryptedBlobNonce: NONCE_12,
        encryptedBlobAadHash: HASH_32,
        blobVersion: 1,
        aeadAlg: "AES-GCM-256" as const,
        dekId: DEK,
      },
      status: "active" as const,
    }

    // When
    const first = await wallets.compareAndSwap(update)
    const stale = await wallets.compareAndSwap({
      ...update,
      ciphertext: { ...update.ciphertext, encryptedBlob: "stale-overwrite" },
    })
    const stored = await wallets.findById(ALICE, WALLET)

    // Then
    expect(first).toEqual({ kind: "updated", walletVersion: 2 })
    expect(stale).toEqual({ kind: "conflict_or_not_found" })
    expect(stored).toMatchObject({ walletVersion: 2, encryptedBlob: "encrypted-v2" })
  })

  it("Given another user's wallet ID When read and update are attempted Then both are denied without revealing ownership", async () => {
    // Given
    const wallets = new WalletsRepository(database)

    // When
    const read = await wallets.findById(BOB, WALLET)
    const write = await wallets.compareAndSwap({
      userId: BOB,
      walletId: WALLET,
      expectedWalletVersion: 2,
      ciphertext: {
        encryptedBlob: "cross-user-overwrite",
        encryptedBlobNonce: NONCE_12,
        encryptedBlobAadHash: HASH_32,
        blobVersion: 2,
        aeadAlg: "AES-GCM-256",
        dekId: DEK,
      },
      status: "active",
    })

    // Then
    expect(read).toBeUndefined()
    expect(write).toEqual({ kind: "conflict_or_not_found" })
  })
})
