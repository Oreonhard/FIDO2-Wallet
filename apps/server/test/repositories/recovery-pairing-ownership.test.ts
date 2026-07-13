import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { WrappingVersionSchema } from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas } from "../../src/db/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import { PairingError } from "../../src/pairing/errors.ts"
import { createPostgresPairingService } from "../../src/pairing/postgres.ts"
import {
  type PairingSessionsRequest,
  PairingSessionsRequestSchema,
} from "../../src/pairing/schema-types.ts"
import { AuditEventsRepository } from "../../src/repositories/audit-events-repository.ts"
import { WalletRecoveryWrappingsRepository } from "../../src/repositories/wallet-recovery-wrappings-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../../src/repositories/webauthn-credentials-repository.ts"
import { FakeClock } from "../helpers/fake-clock.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "../schema/postgres-test-harness.ts"
import {
  ALICE,
  BOB,
  CREDENTIAL,
  DEK,
  HASH_32,
  NONCE_12,
  PAIRING,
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
  await new WalletsRepository(database).completeInitial({
    userId: ALICE,
    walletId: WALLET,
    expectedWalletVersion: 1,
    ciphertext: {
      encryptedBlob: "wallet-primary-ciphertext",
      encryptedBlobNonce: NONCE_12,
      encryptedBlobAadHash: HASH_32,
      blobVersion: 1,
      aeadAlg: "AES-GCM-256",
      dekId: DEK,
    },
    status: "active",
  })
  await new WebAuthnCredentialsRepository(database).create({
    id: CREDENTIAL,
    userId: ALICE,
    webAuthnCredentialId: "raw-credential-pairing-owner",
    publicKeyCose: Uint8Array.from([4, 5, 6]),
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

function recoveryInput(suffix: string) {
  return {
    id: DatabaseIdSchemas.recoveryWrapping.parse(`recovery_wrapping_${suffix}`),
    userId: ALICE,
    walletId: WALLET,
    walletVersion: 1,
    dekId: DEK,
    recoveryMethodType: "random_code" as const,
    recoveryKeyId: DatabaseIdSchemas.recoveryKey.parse("recovery_primary"),
    kdfAlg: "HKDF-SHA256" as const,
    kdfSalt: HASH_32,
    kdfInfo: `wallet-recovery:${suffix}`,
    kdfInfoHash: HASH_32,
    wrappingAlg: "AES-GCM-256" as const,
    wrappingVersion: WrappingVersionSchema.parse(1),
    wrappedDek: `recovery-wrapped-${suffix}`,
    wrappedDekNonce: NONCE_12,
    wrappedDekAadHash: HASH_32,
  }
}

describe("recovery and pairing wallet ownership", () => {
  it("Given one recovery wrapping When version two commits and version one retries Then stale material cannot replace it", async () => {
    // Given
    const repository = new WalletRecoveryWrappingsRepository(database)
    await repository.create(recoveryInput("initial"))

    // When
    const updated = await repository.replaceActive({
      ...recoveryInput("updated"),
      expectedWrappingVersion: WrappingVersionSchema.parse(1),
      wrappingVersion: WrappingVersionSchema.parse(2),
    })
    const stale = await repository.replaceActive({
      ...recoveryInput("stale"),
      expectedWrappingVersion: WrappingVersionSchema.parse(1),
      wrappingVersion: WrappingVersionSchema.parse(2),
    })
    const active = await repository.findActiveForWallet(ALICE, WALLET)

    // Then
    expect(updated).toEqual({ kind: "updated", wrappingVersion: 2 })
    expect(stale).toEqual({ kind: "conflict_or_not_found" })
    expect(active).toHaveLength(1)
    expect(active[0]).toMatchObject({ wrappedDek: "recovery-wrapped-updated" })
  })

  it("Given another user's wallet identifier When recovery, pairing, and audit access is attempted Then every repository denies it", async () => {
    // Given
    const recovery = new WalletRecoveryWrappingsRepository(database)
    const pairing = createPostgresPairingService({ database, clock: new FakeClock(0) })
    const audit = new AuditEventsRepository(database)

    // When
    const recoveryRead = await recovery.findActiveForWallet(BOB, WALLET)
    const pairingCreateError = await pairing.create(BOB, WALLET, pairingRequest()).then(
      () => undefined,
      (error: unknown) => error,
    )
    const auditAppend = await audit.append({
      id: DatabaseIdSchemas.auditEvent.parse("audit_cross_user"),
      userId: BOB,
      walletId: WALLET,
      eventType: "wallet.read",
      metadata: { result: "denied" },
      occurredAt: new Date(1_000),
    })

    // Then
    expect(recoveryRead).toEqual([])
    expect(pairingCreateError).toBeInstanceOf(PairingError)
    expect(pairingCreateError).toMatchObject({
      code: "wallet_not_found",
    })
    expect(auditAppend).toBe(false)
    await expect(
      database
        .selectFrom("device_pairing_sessions")
        .select("id")
        .where("id", "=", PAIRING)
        .executeTakeFirst(),
    ).resolves.toBeUndefined()
  })
})

function pairingRequest(): PairingSessionsRequest {
  return PairingSessionsRequestSchema.parse({
    d1DeviceName: "Alice iPhone",
    d1EphemeralPublicKey: HASH_32,
    recentAssertion: {
      challengeId: "challenge_pairing_owner",
      credentialId: CREDENTIAL,
      assertionResponse: {
        id: "assertion-id",
        rawId: "assertion-id",
        type: "public-key",
        response: {
          clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
          authenticatorData: "AQID",
          signature: "BAUG",
        },
        clientExtensionResults: {},
      },
    },
  })
}
