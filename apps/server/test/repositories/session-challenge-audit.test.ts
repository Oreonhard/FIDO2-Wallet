import { createHash } from "node:crypto"
import type { Kysely } from "kysely"
import { sql } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { ChallengeIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas } from "../../src/db/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import {
  AuditEventsRepository,
  AuditMetadataRejectedError,
} from "../../src/repositories/audit-events-repository.ts"
import { AuthSessionsRepository } from "../../src/repositories/auth-sessions-repository.ts"
import { PostgresWebAuthnChallengesRepository } from "../../src/repositories/postgres-webauthn-challenges-repository.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "../schema/postgres-test-harness.ts"
import { ALICE, BOB, seedUsers, seedWallet, WALLET } from "./repository-fixtures.ts"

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

describe("session, challenge, and append-only audit repositories", () => {
  it("Given expired and revoked token hashes When sessions resolve Then neither authenticates", async () => {
    // Given
    const repository = new AuthSessionsRepository(database)
    const expiredHash = createHash("sha256").update("expired-token").digest()
    const revokedHash = createHash("sha256").update("revoked-token").digest()
    await repository.create({
      id: DatabaseIdSchemas.authSession.parse("session_expired"),
      userId: ALICE,
      tokenHash: expiredHash,
      expiresAt: new Date(1_000),
      createdAt: new Date(0),
    })
    await repository.create({
      id: DatabaseIdSchemas.authSession.parse("session_revoked"),
      userId: ALICE,
      tokenHash: revokedHash,
      expiresAt: new Date(10_000),
      createdAt: new Date(0),
    })
    await repository.revoke(
      ALICE,
      DatabaseIdSchemas.authSession.parse("session_revoked"),
      new Date(500),
    )

    // When
    const expired = await repository.resolve(expiredHash, new Date(2_000))
    const revoked = await repository.resolve(revokedHash, new Date(2_000))

    // Then
    expect(expired).toEqual({ kind: "expired" })
    expect(revoked).toEqual({ kind: "revoked" })
  })

  it("Given a short-lived challenge When it is consumed twice Then the replay is rejected atomically", async () => {
    // Given
    const repository = new PostgresWebAuthnChallengesRepository(database, () => 0)
    const id = ChallengeIdSchema.parse("challenge_replay")
    await repository.insert({
      id,
      challenge: "challenge-public-value",
      userId: ALICE,
      ceremony: "authentication",
      expiresAtMs: 2_000,
      consumedAtMs: null,
    })

    // When
    const first = await repository.consume({
      challengeId: id,
      userId: ALICE,
      ceremony: "authentication",
      nowMs: 1_000,
    })
    const replay = await repository.consume({
      challengeId: id,
      userId: ALICE,
      ceremony: "authentication",
      nowMs: 1_001,
    })

    // Then
    expect(first).toEqual({ kind: "consumed", challenge: "challenge-public-value" })
    expect(replay).toEqual({ kind: "already_consumed" })
  })

  it("Given an expired challenge When consumption is attempted Then expiry is returned without consumption", async () => {
    // Given
    const repository = new PostgresWebAuthnChallengesRepository(database, () => 0)
    const id = ChallengeIdSchema.parse("challenge_expired_database")
    await repository.insert({
      id,
      challenge: "expired-challenge-public-value",
      userId: ALICE,
      ceremony: "registration",
      expiresAtMs: 2_000,
      consumedAtMs: null,
    })

    // When
    const result = await repository.consume({
      challengeId: id,
      userId: ALICE,
      ceremony: "registration",
      nowMs: 2_001,
    })

    // Then
    expect(result).toEqual({ kind: "expired" })
  })

  it("Given another user's challenge When consumption is attempted Then ownership denial does not burn it", async () => {
    // Given
    const repository = new PostgresWebAuthnChallengesRepository(database, () => 0)
    const id = ChallengeIdSchema.parse("challenge_cross_user_database")
    await repository.insert({
      id,
      challenge: "owned-challenge-public-value",
      userId: ALICE,
      ceremony: "registration",
      expiresAtMs: 2_000,
      consumedAtMs: null,
    })

    // When
    const denied = await repository.consume({
      challengeId: id,
      userId: BOB,
      ceremony: "registration",
      nowMs: 1_000,
    })

    // Then
    expect(denied).toEqual({ kind: "user_mismatch" })
    const stored = await database
      .selectFrom("webauthn_challenges")
      .select("consumed_at")
      .where("id", "=", id)
      .executeTakeFirstOrThrow()
    expect(stored.consumed_at).toBeNull()
  })

  it.each([
    "wallet_DEK",
    "Raw-Extension-Results",
    "shared_secret",
    "PrfOutput",
  ])("Given audit metadata containing %s When append is attempted Then no event is stored", async (forbiddenKey) => {
    // Given
    const repository = new AuditEventsRepository(database)
    const metadata = { publicAction: "wallet_read", nested: { [forbiddenKey]: "sentinel" } }
    const eventId = DatabaseIdSchemas.auditEvent.parse(
      `audit_${forbiddenKey.replaceAll(/[^A-Za-z0-9]/gu, "")}`,
    )

    // When
    const append = repository.append({
      id: eventId,
      userId: ALICE,
      walletId: WALLET,
      eventType: "wallet.read",
      metadata,
      occurredAt: new Date(1_000),
    })

    // Then
    await expect(append).rejects.toBeInstanceOf(AuditMetadataRejectedError)
    await expect(repository.existsForWallet(ALICE, WALLET, eventId)).resolves.toBe(false)
  })

  it("Given a public audit event When mutation is attempted Then PostgreSQL preserves append-only history", async () => {
    // Given
    const repository = new AuditEventsRepository(database)
    const eventId = DatabaseIdSchemas.auditEvent.parse("audit_append_only")
    await repository.append({
      id: eventId,
      userId: ALICE,
      walletId: WALLET,
      eventType: "wallet.read",
      metadata: { clientObservedPrfEnabled: true, result: "allowed" },
      occurredAt: new Date(1_000),
    })

    // When
    const mutation = sql`
      update audit_events
      set event_type = 'wallet.changed'
      where id = ${eventId}
    `.execute(database)

    // Then
    await expect(mutation).rejects.toThrow(/append-only/u)
    await expect(repository.existsForWallet(ALICE, WALLET, eventId)).resolves.toBe(true)
  })
})
