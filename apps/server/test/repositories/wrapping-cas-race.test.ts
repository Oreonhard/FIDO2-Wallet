import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { encodeBytesToBase64Url } from "../../../../packages/protocol/src/base64url.ts"
import {
  createDekWrappingAad,
  deriveWalletKek,
} from "../../../../packages/protocol/src/crypto-vectors.ts"
import {
  DekIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import { Sha256Base64UrlSchema } from "../../../../packages/protocol/src/schema-primitives.ts"
import { DatabaseIdSchemas } from "../../src/db/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import { WalletKeyWrappingsRepository } from "../../src/repositories/wallet-key-wrappings-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../../src/repositories/webauthn-credentials-repository.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "../schema/postgres-test-harness.ts"
import {
  installPostgresInsertBarrier,
  waitUntilWalletRowLockBlocked,
} from "./postgres-insert-barrier.ts"
import {
  ALICE,
  CREDENTIAL,
  HASH_32,
  NONCE_12,
  seedUsers,
  seedWallet,
} from "./repository-fixtures.ts"

const WALLET = WalletIdSchema.parse("wallet_key_create_race")
const DEK = DekIdSchema.parse("dek_key_create_race")
const RP_ID = "wallet.example.test"
const SYNTHETIC_PRF_OUTPUT = Uint8Array.from({ length: 32 }, (_, index) => index + 1)
let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
  await seedUsers(database)
  await seedWallet(database, WALLET)
  await new WebAuthnCredentialsRepository(database).create({
    id: CREDENTIAL,
    userId: ALICE,
    webAuthnCredentialId: "raw-credential-key-race",
    publicKeyCose: Uint8Array.from([1, 2, 3]),
    signCount: 0,
    signCountReliability: "unknown",
    transports: ["internal"],
    backupEligible: true,
    backupState: true,
    userVerifiedRequired: true,
    clientObservedPrfEnabled: true,
    prfSelfTestPassed: true,
    rpId: RP_ID,
    originAllowlistVersion: 1,
  })
})

afterAll(async () => {
  await fixture?.cleanup()
})

function keyRaceInput() {
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const kdf = deriveWalletKek({
    prfOutput: SYNTHETIC_PRF_OUTPUT,
    rpId: RP_ID,
    userId: ALICE,
    walletId: WALLET,
    credentialId: CREDENTIAL,
    wrappingVersion,
  })
  const kdfInfoHash = Sha256Base64UrlSchema.parse(encodeBytesToBase64Url(kdf.infoHash))
  const wrappedDekAadHash = encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: RP_ID,
      user_id: ALICE,
      wallet_id: WALLET,
      credential_id: CREDENTIAL,
      prf_input_hash: Sha256Base64UrlSchema.parse(HASH_32),
      wrapping_version: wrappingVersion,
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_info_hash: kdfInfoHash,
      dek_id: DEK,
    }).hash,
  )
  return {
    id: DatabaseIdSchemas.keyWrapping.parse("wrapping_key_create_race"),
    userId: ALICE,
    walletId: WALLET,
    walletVersion: 1,
    credentialId: CREDENTIAL,
    dekId: DEK,
    prfInput: HASH_32,
    prfInputHash: HASH_32,
    kdfAlg: "HKDF-SHA256" as const,
    kdfInfo: kdf.info,
    kdfInfoHash,
    wrappingAlg: "AES-GCM-256" as const,
    wrappingVersion,
    wrappedDek: "wrapped-key-create-race",
    wrappedDekNonce: NONCE_12,
    wrappedDekAadHash,
  }
}

describe("key wrapping wallet CAS race", () => {
  it("Given a key insert owns the wallet lock When wallet CAS races it Then source-backed crypto metadata remains compatible", async () => {
    const wrappings = new WalletKeyWrappingsRepository(database)
    const wallets = new WalletsRepository(database)
    const barrier = await installPostgresInsertBarrier(database, "key")
    const input = keyRaceInput()

    try {
      const createPromise = wrappings.create(input)
      await barrier.waitUntilBlocked()
      const walletUpdatePromise = wallets.compareAndSwap({
        userId: ALICE,
        walletId: WALLET,
        expectedWalletVersion: 1,
        ciphertext: {
          encryptedBlob: "key-create-race-ciphertext",
          encryptedBlobNonce: NONCE_12,
          encryptedBlobAadHash: HASH_32,
          blobVersion: 1,
          aeadAlg: "AES-GCM-256",
          dekId: DEK,
        },
        status: "active",
      })
      await waitUntilWalletRowLockBlocked(database, "key")
      await barrier.release()
      const [created, walletUpdate] = await Promise.all([createPromise, walletUpdatePromise])
      const wallet = await wallets.findById(ALICE, WALLET)
      const active = await wrappings.findActiveForWallet(ALICE, WALLET)

      expect(created).toBe(true)
      expect(walletUpdate).toEqual({ kind: "updated", walletVersion: 2 })
      expect(wallet?.walletVersion).toBe(2)
      expect(active).toHaveLength(1)
      const stored = active[0]
      expect(stored).toMatchObject({
        walletVersion: 2,
        dekId: input.dekId,
        prfInput: input.prfInput,
        prfInputHash: input.prfInputHash,
        kdfInfo: input.kdfInfo,
        kdfInfoHash: input.kdfInfoHash,
        wrappingVersion: input.wrappingVersion,
        wrappedDek: input.wrappedDek,
        wrappedDekNonce: input.wrappedDekNonce,
        wrappedDekAadHash: input.wrappedDekAadHash,
      })
      if (stored === undefined) throw new Error("active key wrapping missing after serialized race")
      const recomputedKdf = deriveWalletKek({
        prfOutput: SYNTHETIC_PRF_OUTPUT,
        rpId: RP_ID,
        userId: ALICE,
        walletId: stored.walletId,
        credentialId: stored.credentialId,
        wrappingVersion: stored.wrappingVersion,
      })
      expect(recomputedKdf.info).toBe(stored.kdfInfo)
      expect(encodeBytesToBase64Url(recomputedKdf.infoHash)).toBe(stored.kdfInfoHash)
      const recomputedAad = createDekWrappingAad({
        purpose: "wallet-dek-wrap",
        rp_id: RP_ID,
        user_id: stored.userId,
        wallet_id: stored.walletId,
        credential_id: stored.credentialId,
        prf_input_hash: Sha256Base64UrlSchema.parse(stored.prfInputHash),
        wrapping_version: stored.wrappingVersion,
        wrapping_alg: stored.wrappingAlg,
        kdf_alg: stored.kdfAlg,
        kdf_info_hash: Sha256Base64UrlSchema.parse(stored.kdfInfoHash),
        dek_id: stored.dekId,
      })
      expect(encodeBytesToBase64Url(recomputedAad.hash)).toBe(stored.wrappedDekAadHash)
    } finally {
      await barrier.release()
      await barrier.cleanup()
    }
  })
})
