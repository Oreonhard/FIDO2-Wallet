import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { encodeBytesToBase64Url } from "../../../../packages/protocol/src/base64url.ts"
import {
  DekIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas } from "../../src/db/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import { WalletRecoveryWrappingsRepository } from "../../src/repositories/wallet-recovery-wrappings-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "../schema/postgres-test-harness.ts"
import {
  installPostgresInsertBarrier,
  waitUntilWalletRowLockBlocked,
} from "./postgres-insert-barrier.ts"
import { installPostgresWalletUpdateBarrier } from "./postgres-wallet-update-barrier.ts"
import { ALICE, HASH_32, NONCE_12, seedUsers, seedWallet } from "./repository-fixtures.ts"

const CREATE_FIRST_WALLET = WalletIdSchema.parse("wallet_recovery_create_race")
const CREATE_FIRST_DEK = DekIdSchema.parse("dek_recovery_create_race")
const CAS_FIRST_WALLET = WalletIdSchema.parse("wallet_recovery_cas_race")
const CAS_FIRST_DEK = DekIdSchema.parse("dek_recovery_cas_race")
const KDF_SALT = encodeBytesToBase64Url(Uint8Array.from({ length: 32 }, () => 2))
const KDF_INFO_HASH = encodeBytesToBase64Url(Uint8Array.from({ length: 32 }, () => 3))
const WRAPPED_DEK_NONCE = encodeBytesToBase64Url(Uint8Array.from({ length: 12 }, () => 4))
const WRAPPED_DEK_AAD_HASH = encodeBytesToBase64Url(Uint8Array.from({ length: 32 }, () => 5))
let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
  await seedUsers(database)
  await seedWallet(database, CREATE_FIRST_WALLET)
  await seedWallet(database, CAS_FIRST_WALLET)
})

afterAll(async () => {
  await fixture?.cleanup()
})

function recoveryInput(walletId: typeof CREATE_FIRST_WALLET, dekId: typeof CREATE_FIRST_DEK) {
  return {
    id: DatabaseIdSchemas.recoveryWrapping.parse(`recovery_wrapping_${walletId}`),
    userId: ALICE,
    walletId,
    walletVersion: 1,
    dekId,
    recoveryMethodType: "random_code" as const,
    recoveryKeyId: DatabaseIdSchemas.recoveryKey.parse(`recovery_key_${walletId}`),
    kdfAlg: "HKDF-SHA256" as const,
    kdfSalt: KDF_SALT,
    kdfInfo: `wallet-recovery:v1:${walletId}:1`,
    kdfInfoHash: KDF_INFO_HASH,
    wrappingAlg: "AES-GCM-256" as const,
    wrappingVersion: WrappingVersionSchema.parse(1),
    wrappedDek: `recovery-wrapped-material-${walletId}`,
    wrappedDekNonce: WRAPPED_DEK_NONCE,
    wrappedDekAadHash: WRAPPED_DEK_AAD_HASH,
  }
}

function walletCasInput(walletId: typeof CREATE_FIRST_WALLET, dekId: typeof CREATE_FIRST_DEK) {
  return {
    userId: ALICE,
    walletId,
    expectedWalletVersion: 1,
    ciphertext: {
      encryptedBlob: `ciphertext-${walletId}`,
      encryptedBlobNonce: NONCE_12,
      encryptedBlobAadHash: HASH_32,
      blobVersion: 1,
      aeadAlg: "AES-GCM-256" as const,
      dekId,
    },
    status: "active" as const,
  }
}

describe("recovery wrapping wallet CAS race", () => {
  it("Given recovery create owns the wallet lock When wallet CAS races it Then create alone wins without relabeling crypto metadata", async () => {
    const recovery = new WalletRecoveryWrappingsRepository(database)
    const wallets = new WalletsRepository(database)
    const barrier = await installPostgresInsertBarrier(database, "recovery")
    const input = recoveryInput(CREATE_FIRST_WALLET, CREATE_FIRST_DEK)

    try {
      const createPromise = recovery.create(input)
      await barrier.waitUntilBlocked()
      const walletUpdatePromise = wallets.compareAndSwap(
        walletCasInput(CREATE_FIRST_WALLET, CREATE_FIRST_DEK),
      )
      await waitUntilWalletRowLockBlocked(database, "recovery")
      await barrier.release()
      const [created, walletUpdate] = await Promise.all([createPromise, walletUpdatePromise])
      const wallet = await wallets.findById(ALICE, CREATE_FIRST_WALLET)
      const active = await recovery.findActiveForWallet(ALICE, CREATE_FIRST_WALLET)

      expect(created).toBe(true)
      expect(walletUpdate).toEqual({ kind: "conflict_or_not_found" })
      expect(wallet).toMatchObject({
        walletVersion: 1,
        encryptedBlob: null,
        encryptedBlobNonce: null,
        encryptedBlobAadHash: null,
        dekId: null,
        status: "initializing",
      })
      expect(active).toHaveLength(1)
      expect(active[0]).toMatchObject({
        walletVersion: 1,
        dekId: input.dekId,
        recoveryKeyId: input.recoveryKeyId,
        kdfAlg: input.kdfAlg,
        kdfSalt: input.kdfSalt,
        kdfInfo: input.kdfInfo,
        kdfInfoHash: input.kdfInfoHash,
        wrappingAlg: input.wrappingAlg,
        wrappingVersion: input.wrappingVersion,
        wrappedDek: input.wrappedDek,
        wrappedDekNonce: input.wrappedDekNonce,
        wrappedDekAadHash: input.wrappedDekAadHash,
        active: true,
      })
    } finally {
      await barrier.release()
      await barrier.cleanup()
    }
  })

  it("Given wallet CAS owns the wallet lock When recovery create races it Then CAS alone wins and stale material is not inserted", async () => {
    const recovery = new WalletRecoveryWrappingsRepository(database)
    const wallets = new WalletsRepository(database)
    const barrier = await installPostgresWalletUpdateBarrier(database)
    const input = recoveryInput(CAS_FIRST_WALLET, CAS_FIRST_DEK)

    try {
      const walletUpdatePromise = wallets.compareAndSwap(
        walletCasInput(CAS_FIRST_WALLET, CAS_FIRST_DEK),
      )
      await barrier.waitUntilBlocked()
      const createPromise = recovery.create(input)
      await waitUntilWalletRowLockBlocked(database, "wallet_update")
      await barrier.release()
      const [walletUpdate, created] = await Promise.all([walletUpdatePromise, createPromise])
      const wallet = await wallets.findById(ALICE, CAS_FIRST_WALLET)
      const active = await recovery.findActiveForWallet(ALICE, CAS_FIRST_WALLET)

      expect(walletUpdate).toEqual({ kind: "updated", walletVersion: 2 })
      expect(created).toBe(false)
      expect(wallet).toMatchObject({
        walletVersion: 2,
        encryptedBlob: `ciphertext-${CAS_FIRST_WALLET}`,
        dekId: CAS_FIRST_DEK,
        status: "active",
      })
      expect(active).toEqual([])
    } finally {
      await barrier.release()
      await barrier.cleanup()
    }
  })
})
