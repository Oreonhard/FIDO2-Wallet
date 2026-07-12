import { describe, expect, it } from "vitest"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import { createServer } from "../src/server.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import {
  D1_KEY,
  fakeRecentAssertion,
  NOW_MS,
  OLD_CREDENTIAL,
  USER,
  WALLET,
} from "./helpers/phase-05-wave1-fixture.ts"

describe("phase 05 wave 1 server composition", () => {
  it("Given the default createServer composition When recovery and pairing routes are called Then feature routes are installed", async () => {
    // Given
    const clock = new FakeClock(NOW_MS)
    const auth = new InMemoryAuthSessionProvider()
    const issued = await auth.issueDevSession({ userId: USER, expiresAtMs: NOW_MS + 60_000 })
    const app = createServer({
      mode: "test",
      sessionProvider: auth,
      devSessionIssuer: auth,
      clock,
    })

    try {
      // When
      const recovery = await app.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/recovery/options`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {},
      })
      const pairing = await app.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/pairing/sessions`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          d1DeviceName: "iPhone 16 Pro",
          d1EphemeralPublicKey: D1_KEY,
          recentAssertion: fakeRecentAssertion(OLD_CREDENTIAL),
        },
      })

      // Then
      expect(recovery.statusCode).toBe(404)
      expect(recovery.json()).toMatchObject({ error: { code: "wallet_not_found" } })
      expect(pairing.statusCode).toBe(404)
      expect(pairing.json()).toMatchObject({ error: { code: "wallet_not_found" } })
    } finally {
      await app.close()
    }
  })
})
