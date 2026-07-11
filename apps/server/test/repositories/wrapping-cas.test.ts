import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import {
  CredentialIdSchema,
  DekIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas } from "../../src/db/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import { WalletKeyWrappingsRepository } from "../../src/repositories/wallet-key-wrappings-repository.ts"
import { WebAuthnCredentialsRepository } from "../../src/repositories/webauthn-credentials-repository.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "../schema/postgres-test-harness.ts"
import {
  ALICE,
  CREDENTIAL,
  DEK,
  HASH_32,
  NONCE_12,
  SECOND_WALLET,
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
  await seedWallet(database, SECOND_WALLET)
  await new WebAuthnCredentialsRepository(database).create({
    id: CREDENTIAL,
    userId: ALICE,
    webAuthnCredentialId: "raw-credential-alice-phone",
    publicKeyCose: Uint8Array.from([1, 2, 3]),
    signCount: 0,
    signCountReliability: "unknown",
    transports: ["internal"],
    backupEligible: true,
    backupState: true,
    userVerifiedRequired: true,
    clientObservedPrfEnabled: true,
    prfSelfTestPassed: true,
    rpId: "wallet.example.test",
    originAllowlistVersion: 1,
  })
})

afterAll(async () => {
  await fixture?.cleanup()
})

function wrappingInput(walletId: typeof WALLET, suffix: string) {
  return {
    id: DatabaseIdSchemas.keyWrapping.parse(`wrapping_${suffix}`),
    userId: ALICE,
    walletId,
    walletVersion: 1,
    credentialId: CREDENTIAL,
    dekId: walletId === WALLET ? DEK : DekIdSchema.parse("dek_concurrent"),
    prfInput: HASH_32,
    prfInputHash: HASH_32,
    kdfAlg: "HKDF-SHA256" as const,
    kdfInfo: `wallet-kek:${suffix}`,
    kdfInfoHash: HASH_32,
    wrappingAlg: "AES-GCM-256" as const,
    wrappingVersion: WrappingVersionSchema.parse(1),
    wrappedDek: `wrapped-${suffix}`,
    wrappedDekNonce: NONCE_12,
    wrappedDekAadHash: HASH_32,
  }
}

describe("key wrapping optimistic concurrency", () => {
  it("Given wrapping version one When replacement succeeds and a stale replacement follows Then only version two remains active", async () => {
    // Given
    const repository = new WalletKeyWrappingsRepository(database)
    await repository.create(wrappingInput(WALLET, "initial"))

    // When
    const updated = await repository.replaceActive({
      ...wrappingInput(WALLET, "updated"),
      expectedWrappingVersion: WrappingVersionSchema.parse(1),
      wrappingVersion: WrappingVersionSchema.parse(2),
    })
    const stale = await repository.replaceActive({
      ...wrappingInput(WALLET, "stale"),
      expectedWrappingVersion: WrappingVersionSchema.parse(1),
      wrappingVersion: WrappingVersionSchema.parse(2),
    })
    const active = await repository.findActiveForWallet(ALICE, WALLET)

    // Then
    expect(updated).toEqual({ kind: "updated", wrappingVersion: 2 })
    expect(stale).toEqual({ kind: "conflict_or_not_found" })
    expect(active).toHaveLength(1)
    expect(active[0]).toMatchObject({ wrappedDek: "wrapped-updated", wrappingVersion: 2 })
  })

  it("Given one active wrapping When two compare-and-swap replacements race Then exactly one commits", async () => {
    // Given
    const repository = new WalletKeyWrappingsRepository(database)
    const concurrentWallet = WalletIdSchema.parse(SECOND_WALLET)
    const concurrentCredential = CredentialIdSchema.parse(CREDENTIAL)
    await repository.create(wrappingInput(concurrentWallet, "concurrent-initial"))

    // When
    const results = await Promise.all([
      repository.replaceActive({
        ...wrappingInput(concurrentWallet, "concurrent-a"),
        credentialId: concurrentCredential,
        expectedWrappingVersion: WrappingVersionSchema.parse(1),
        wrappingVersion: WrappingVersionSchema.parse(2),
      }),
      repository.replaceActive({
        ...wrappingInput(concurrentWallet, "concurrent-b"),
        credentialId: concurrentCredential,
        expectedWrappingVersion: WrappingVersionSchema.parse(1),
        wrappingVersion: WrappingVersionSchema.parse(2),
      }),
    ])

    // Then
    expect(results.filter((result) => result.kind === "updated")).toHaveLength(1)
    expect(results.filter((result) => result.kind === "conflict_or_not_found")).toHaveLength(1)
    await expect(repository.findActiveForWallet(ALICE, concurrentWallet)).resolves.toHaveLength(1)
  })
})
