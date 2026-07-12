import type { Kysely } from "kysely"
import { sql } from "kysely"
import { describe, expect, it } from "vitest"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { Database } from "../../src/db/schema.ts"
import { canonicalTranscriptHash, pairingTransferAad } from "../../src/pairing/client-crypto.ts"
import { PairingTransferTranscriptSchema } from "../../src/pairing/schema-types.ts"
import { FakeClock } from "../helpers/fake-clock.ts"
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
  seedActiveWallet,
  USER,
  WALLET,
} from "../helpers/phase-05-wave1-fixture.ts"
import { createMigratedTestDatabase } from "../schema/postgres-test-harness.ts"

const TAMPERED_HASH = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"

describe("pairing wrapping metadata adversarial cases", () => {
  it.each([
    ["prfInput", "prfInput"],
    ["kdfInfo", "kdfInfo"],
    ["wrappedDEKAad", "wrappedDEKAad"],
  ] as const)("Given a valid transferred pairing When %s is tampered Then HTTP 400 rejects and no key wrapping is stored", async (_label, field) => {
    const context = await createTransferredPairing()
    try {
      const response = await context.app.inject({
        method: "POST",
        url: `/v1/pairing/${context.sessionId}/complete`,
        headers: context.headers,
        payload: {
          sessionId: context.sessionId,
          transferTranscriptHash: context.transferTranscriptHash,
          keyWrapping: tamperedKeyWrapping(field),
        },
      })

      const storedCount = await storedWrappingCount(context.database)
      expect({ statusCode: response.statusCode, storedCount }).toEqual({
        statusCode: 400,
        storedCount: 0,
      })
      expect(response.json()).toMatchObject({ error: { code: "invalid_aad_hash" } })
    } finally {
      await context.cleanup()
    }
  })
})

type TamperedField = "prfInput" | "kdfInfo" | "wrappedDEKAad"

function tamperedKeyWrapping(field: TamperedField) {
  const wrapping = keyWrapping()
  switch (field) {
    case "prfInput":
      return { ...wrapping, prfInput: TAMPERED_HASH }
    case "kdfInfo":
      return { ...wrapping, kdfInfo: "wallet-kek:v1:tampered" }
    case "wrappedDEKAad":
      return { ...wrapping, wrappedDEKAad: TAMPERED_HASH }
  }
}

async function createTransferredPairing() {
  const fixture = await createMigratedTestDatabase()
  const clock = new FakeClock(NOW_MS)
  const auth = new InMemoryAuthSessionProvider()
  const webauthn = await seedActiveWallet({ database: fixture.database, clock })
  const app = createPostgresFeatureApp({ database: fixture.database, clock, auth })
  const issued = await auth.issueDevSession({ userId: USER, expiresAtMs: NOW_MS + 60_000 })
  const headers = { authorization: `Bearer ${issued.token}` }
  try {
    const created = await app.inject({
      method: "POST",
      url: `/v1/wallets/${WALLET}/pairing/sessions`,
      headers,
      payload: {
        d1DeviceName: "iPhone 16 Pro",
        d1EphemeralPublicKey: D1_KEY,
        recentAssertion: webauthn.recentAssertion(),
      },
    })
    expect(created.statusCode).toBe(201)
    const sessionId = created.json<{ readonly sessionId: string }>().sessionId
    const joined = await app.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/join`,
      headers,
      payload: { sessionId, d2DeviceName: "iPad Pro", d2EphemeralPublicKey: D2_KEY },
    })
    expect(joined.statusCode).toBe(200)
    const joinBody = joined.json<{
      readonly preRegistrationTranscript: Record<string, unknown>
      readonly preRegistrationTranscriptHash: string
    }>()
    const approved = await app.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/approve`,
      headers,
      payload: {
        sessionId,
        preRegistrationTranscriptHash: joinBody.preRegistrationTranscriptHash,
        sasConfirmed: true,
      },
    })
    expect(approved.statusCode).toBe(200)
    const transferTranscript = PairingTransferTranscriptSchema.parse({
      ...joinBody.preRegistrationTranscript,
      newCredentialId: NEW_CREDENTIAL,
    })
    const transferTranscriptHash = canonicalTranscriptHash(transferTranscript)
    const transferred = await app.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/dek-transfer`,
      headers,
      payload: {
        sessionId,
        transferTranscript,
        transferTranscriptHash,
        encryptedDekPayload: CIPHERTEXT,
        encryptedDekPayloadNonce: NONCE,
        encryptedDekPayloadAad: pairingTransferAad(transferTranscript),
        encryptedDekPayloadHash: HASH,
      },
    })
    expect(transferred.statusCode).toBe(200)
    return {
      app,
      database: fixture.database,
      headers,
      sessionId,
      transferTranscriptHash,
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

async function storedWrappingCount(database: Kysely<Database>) {
  const result = await sql<{ readonly count: number }>`
    select count(*)::integer as count from wallet_key_wrappings
    where user_id = ${USER} and wallet_id = ${WALLET} and credential_id = ${NEW_CREDENTIAL}
  `.execute(database)
  return result.rows[0]?.count ?? 0
}
