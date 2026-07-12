import { describe, expect, it } from "vitest"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import { canonicalTranscriptHash, pairingTransferAad } from "../src/pairing/client-crypto.ts"
import type { PairingJoinResponse } from "../src/pairing/schema-types.ts"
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
  recoveryWrapping,
  seedActiveWallet,
  USER,
  WALLET,
} from "./helpers/phase-05-wave1-fixture.ts"
import { createMigratedTestDatabase } from "./schema/postgres-test-harness.ts"

describe("phase 05 wave 1 server composition", () => {
  it("Given PostgreSQL-backed createServer apps When recovery and pairing continue after restart Then ciphertext state persists", async () => {
    // Given
    const fixture = await createMigratedTestDatabase()
    const clock = new FakeClock(NOW_MS)
    const auth = new InMemoryAuthSessionProvider()
    const issued = await auth.issueDevSession({ userId: USER, expiresAtMs: NOW_MS + 60_000 })

    try {
      const webauthn = await seedActiveWallet({ database: fixture.database, clock })
      const first = createPostgresFeatureApp({ database: fixture.database, clock, auth })

      const storedRecovery = await first.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/recovery/wrappings`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: recoveryWrapping(2),
      })
      const createdPairing = await first.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/pairing/sessions`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          d1DeviceName: "iPhone 16 Pro",
          d1EphemeralPublicKey: D1_KEY,
          recentAssertion: webauthn.recentAssertion(),
        },
      })
      expect(createdPairing.statusCode, JSON.stringify(createdPairing.json())).toBe(201)
      const sessionId = createdPairing.json<{ readonly sessionId: string }>().sessionId
      const joined = await first.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/join`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          d2DeviceName: "iPad Pro",
          d2EphemeralPublicKey: D2_KEY,
        },
      })
      expect(joined.statusCode, JSON.stringify(joined.json())).toBe(200)
      const joinBody = joined.json<PairingJoinResponse>()
      await first.close()

      const second = createPostgresFeatureApp({ database: fixture.database, clock, auth })
      const rejoined = await second.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/join`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          d2DeviceName: "iPad Pro",
          d2EphemeralPublicKey: D2_KEY,
        },
      })
      expect(rejoined.statusCode, JSON.stringify(rejoined.json())).toBe(200)
      const rejoinedBody = rejoined.json<PairingJoinResponse>()
      const transferTranscript = {
        ...rejoinedBody.preRegistrationTranscript,
        newCredentialId: NEW_CREDENTIAL,
      }
      const transferTranscriptHash = canonicalTranscriptHash(transferTranscript)

      // When
      const recoveredOptions = await second.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/recovery/options`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {},
      })
      const approved = await second.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/approve`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          preRegistrationTranscriptHash: joinBody.preRegistrationTranscriptHash,
          sasConfirmed: true,
        },
      })
      const transferred = await second.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/dek-transfer`,
        headers: { authorization: `Bearer ${issued.token}` },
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
      const completed = await second.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/complete`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          transferTranscriptHash,
          keyWrapping: keyWrapping(),
        },
      })
      await second.close()

      const pairingWrapping = await fixture.database
        .selectFrom("wallet_key_wrappings")
        .select(["credential_id", "wrapped_dek", "wrapped_dek_aad_hash"])
        .where("credential_id", "=", NEW_CREDENTIAL)
        .executeTakeFirst()

      // Then
      expect(storedRecovery.statusCode).toBe(200)
      expect(rejoinedBody.preRegistrationTranscript).toMatchObject({
        d1DeviceName: "iPhone 16 Pro",
        d2DeviceName: "iPad Pro",
      })
      expect(recoveredOptions.statusCode).toBe(200)
      expect(approved.statusCode).toBe(200)
      expect(transferred.statusCode).toBe(200)
      expect(completed.statusCode).toBe(200)
      expect(pairingWrapping).toEqual({
        credential_id: NEW_CREDENTIAL,
        wrapped_dek: CIPHERTEXT,
        wrapped_dek_aad_hash: keyWrapping().wrappedDEKAad,
      })
      expect(JSON.stringify(recoveredOptions.json())).not.toMatch(
        /walletPlaintext|walletDEK|sharedSecret|recoverySecret/iu,
      )
    } finally {
      await fixture.cleanup()
    }
  })
})
