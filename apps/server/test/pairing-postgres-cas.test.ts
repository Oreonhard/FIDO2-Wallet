import type { Kysely } from "kysely"
import { sql } from "kysely"
import { describe, expect, it } from "vitest"
import { PairingIdSchema } from "../../../packages/protocol/src/ids.ts"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import type { Database } from "../src/db/schema.ts"
import { canonicalTranscriptHash, pairingTransferAad } from "../src/pairing/client-crypto.ts"
import type { PairingErrorCode } from "../src/pairing/errors.ts"
import {
  PairingPreRegistrationTranscriptSchema,
  PairingTransferTranscriptSchema,
} from "../src/pairing/schema-types.ts"
import { hashJson } from "../src/pairing/service-material.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import {
  CIPHERTEXT,
  createPostgresFeatureApp,
  D1_KEY,
  D2_KEY,
  HASH,
  keyWrapping,
  NEW_CREDENTIAL,
  NONCE,
  NOW_MS,
  OLD_CREDENTIAL,
  seedActiveWallet,
  USER,
  WALLET,
} from "./helpers/phase-05-wave1-fixture.ts"
import { createMigratedTestDatabase } from "./schema/postgres-test-harness.ts"

const BARRIER_FUNCTION = "pairing_status_barrier"
const BARRIER_TRIGGER = "pairing_status_barrier_trigger"
const BARRIER_LOCK = 45_051
const SESSION = PairingIdSchema.parse("pair_wave1")

type BarrierStatus = "dek_transferred" | "completed"
type PairingContext = Awaited<ReturnType<typeof createApprovedPairing>>
type InjectResponse = {
  readonly statusCode: number
  json<T = unknown>(): T
}

describe("pairing postgres status CAS", () => {
  it("Given two PostgreSQL transfer requests read approved When one update wins Then the stale transition returns conflict", async () => {
    // Given
    const context = await createApprovedPairing()

    try {
      const responses = await runConcurrentStatusUpdate(context, "dek_transferred", () =>
        transferDek(context),
      )

      // Then
      expectOnePairingConflict(responses)
      expect((await completePairing(context)).statusCode).toBe(200)
    } finally {
      await context.cleanup()
    }
  })

  it("Given two PostgreSQL complete requests read transferred When one update wins Then stale completion returns typed conflict and one wrapping", async () => {
    // Given
    const context = await createApprovedPairing()

    try {
      expect((await transferDek(context)).statusCode).toBe(200)

      // When
      const responses = await runConcurrentStatusUpdate(context, "completed", () =>
        completePairing(context),
      )

      // Then
      expectOnePairingConflict(responses)
      await expectCompletionCasArtifacts(context)
    } finally {
      await context.cleanup()
    }
  })
})

async function runConcurrentStatusUpdate(
  context: PairingContext,
  targetStatus: BarrierStatus,
  request: () => Promise<InjectResponse>,
): Promise<readonly InjectResponse[]> {
  const barrier = await installPairingStatusBarrier(context.database, targetStatus)
  try {
    const first = request()
    await barrier.waitUntilBlocked()
    const second = request()
    await barrier.waitUntilContenderBlocked()
    await barrier.release()
    return Promise.all([first, second])
  } finally {
    await barrier.cleanup()
  }
}

function expectOnePairingConflict(responses: readonly InjectResponse[]): void {
  expect(
    responses.map((response) => response.statusCode).sort((left, right) => left - right),
  ).toEqual([200, 409])
  const conflict = responses.find((response) => response.statusCode === 409)
  if (conflict === undefined) throw new Error("pairing_conflict_missing")
  const conflictBody = conflict.json<{
    readonly error: { readonly code: PairingErrorCode; readonly message: string }
  }>()
  expect(conflictBody.error.code).toBe("pairing_state_conflict")
  expect(conflictBody.error.message).toBe("Pairing state transition is invalid")
}

function transferDek(context: PairingContext): Promise<InjectResponse> {
  return context.app.inject({
    method: "POST",
    url: `/v1/pairing/${context.sessionId}/dek-transfer`,
    headers: context.headers,
    payload: context.transferPayload,
  })
}

function completePairing(context: PairingContext): Promise<InjectResponse> {
  return context.app.inject({
    method: "POST",
    url: `/v1/pairing/${context.sessionId}/complete`,
    headers: context.headers,
    payload: {
      sessionId: context.sessionId,
      transferTranscriptHash: context.transferTranscriptHash,
      keyWrapping: keyWrapping(),
    },
  })
}

async function expectCompletionCasArtifacts(context: PairingContext): Promise<void> {
  const result = await sql<{ readonly stale_updates: number; readonly wrapping_count: number }>`
    with stale as (
      update device_pairing_sessions set status = 'completed', completed_at = ${new Date(NOW_MS + 1)}
      where id = ${context.sessionId} and user_id = ${USER} and status = 'dek_transferred'
      returning id
    )
    select (select count(*)::integer from stale) as stale_updates,
      (select count(*)::integer from wallet_key_wrappings where user_id = ${USER} and wallet_id = ${WALLET} and credential_id = ${NEW_CREDENTIAL}) as wrapping_count
  `.execute(context.database)
  expect(result.rows[0]?.stale_updates).toBe(0)
  expect(result.rows[0]?.wrapping_count).toBe(1)
}

async function createApprovedPairing() {
  const fixture = await createMigratedTestDatabase()
  const clock = new FakeClock(NOW_MS)
  const auth = new InMemoryAuthSessionProvider()
  await seedActiveWallet({ database: fixture.database, clock })
  const app = createPostgresFeatureApp({ database: fixture.database, clock, auth })

  try {
    const issued = await auth.issueDevSession({ userId: USER, expiresAtMs: NOW_MS + 60_000 })
    const headers = { authorization: `Bearer ${issued.token}` }
    const preRegistrationTranscript = PairingPreRegistrationTranscriptSchema.parse({
      protocol: "wallet-pairing:v1",
      sessionId: SESSION,
      walletId: WALLET,
      walletVersion: 2,
      d1EphemeralPublicKey: D1_KEY,
      d2EphemeralPublicKey: D2_KEY,
      d1DeviceName: "iPhone 16 Pro",
      d2DeviceName: "iPad Pro",
    })
    const transferTranscript = PairingTransferTranscriptSchema.parse({
      ...preRegistrationTranscript,
      newCredentialId: NEW_CREDENTIAL,
    })
    await sql`
      insert into device_pairing_sessions (
        id, user_id, wallet_id, old_device_credential_id, new_device_credential_id, old_device_name, new_device_name,
        old_device_ephemeral_public_key, new_device_ephemeral_public_key, transcript_hash, sas_code_hash,
        encrypted_dek_for_new_device, encrypted_dek_nonce, encrypted_dek_aad_hash, encrypted_dek_hash,
        status, expires_at, approved_at, completed_at
      ) values (
        ${SESSION}, ${USER}, ${WALLET}, ${OLD_CREDENTIAL}, null, ${transferTranscript.d1DeviceName}, ${transferTranscript.d2DeviceName},
        ${D1_KEY}, ${D2_KEY}, null, ${hashJson(preRegistrationTranscript)}, null, null, null, null,
        'approved', ${new Date(NOW_MS + 60_000)}, ${new Date(NOW_MS)}, null
      )
    `.execute(fixture.database)
    const transferTranscriptHash = canonicalTranscriptHash(transferTranscript)
    return {
      app,
      database: fixture.database,
      headers,
      sessionId: SESSION,
      transferTranscriptHash,
      transferPayload: {
        sessionId: SESSION,
        transferTranscript,
        transferTranscriptHash,
        encryptedDekPayload: CIPHERTEXT,
        encryptedDekPayloadNonce: NONCE,
        encryptedDekPayloadAad: pairingTransferAad(transferTranscript),
        encryptedDekPayloadHash: HASH,
      },
      cleanup: async () => {
        await app.close()
        await fixture.cleanup()
      },
    }
  } catch (error) {
    await app.close()
    await fixture.cleanup()
    throw error
  }
}

async function installPairingStatusBarrier(
  database: Kysely<Database>,
  targetStatus: BarrierStatus,
) {
  await sql`create function ${sql.id(BARRIER_FUNCTION)}() returns trigger language plpgsql as $body$ begin perform pg_advisory_xact_lock(${sql.lit(BARRIER_LOCK)}); return new; end; $body$`.execute(
    database,
  )
  await sql`create trigger ${sql.id(BARRIER_TRIGGER)} before update on device_pairing_sessions for each row when (new.status = ${sql.lit(targetStatus)}) execute function ${sql.id(BARRIER_FUNCTION)}()`.execute(
    database,
  )

  const ready = Promise.withResolvers<void>()
  const released = Promise.withResolvers<void>()
  const lockSession = database.connection().execute(async (connection) => {
    await sql`select pg_advisory_lock(${BARRIER_LOCK})`.execute(connection)
    ready.resolve()
    await released.promise
    await sql`select pg_advisory_unlock(${BARRIER_LOCK})`.execute(connection)
  })
  await ready.promise

  return {
    waitUntilBlocked: () => waitForBlockedPairingUpdates(database, 1),
    waitUntilContenderBlocked: () => waitForBlockedPairingUpdates(database, 2),
    release: async () => {
      released.resolve()
      await lockSession
    },
    cleanup: async () => {
      released.resolve()
      await lockSession
      await sql`drop trigger if exists ${sql.id(BARRIER_TRIGGER)} on device_pairing_sessions`.execute(
        database,
      )
      await sql`drop function if exists ${sql.id(BARRIER_FUNCTION)}()`.execute(database)
    },
  }
}

async function waitForBlockedPairingUpdates(
  database: Kysely<Database>,
  expectedCount: number,
): Promise<void> {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    const result = await sql<{ readonly count: number }>`
      select count(*)::integer as count from pg_stat_activity
      where datname = current_database() and query ilike '%device_pairing_sessions%'
        and (wait_event = 'advisory' or wait_event_type = 'Lock')
    `.execute(database)
    if ((result.rows[0]?.count ?? 0) >= expectedCount) return
    await new Promise<void>((resolve) => setImmediate(resolve))
  }
  throw new Error("pairing_status_barrier_timeout")
}
