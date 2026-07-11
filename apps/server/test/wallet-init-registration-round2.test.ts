import { describe, expect, it } from "vitest"
import {
  DUPLICATE_CONTRACT,
  initWallet,
  verifyRegistration,
} from "./helpers/wallet-registration-atomicity-fixture.ts"
import {
  createObservedInMemoryRegistrationApp,
  inMemoryChallengeConsumed,
  inMemoryCredentialCount,
} from "./helpers/wallet-registration-in-memory-observer.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"
const RACE_ATTEMPTS = 50

describe("wallet-init-registration round2 rollback and error boundary", () => {
  it("Given concurrent in-memory registrations with one credential When one conflicts Then the winner remains committed and retry stays 409", async () => {
    for (let attempt = 0; attempt < RACE_ATTEMPTS; attempt += 1) {
      // Given
      const observed = await createObservedInMemoryRegistrationApp()
      const authenticator = createTestAuthenticator(RP_ID)
      const first = await initWallet(observed.app, observed.token)
      const second = await initWallet(observed.app, observed.token)

      try {
        // When
        const responses = await Promise.all([
          verifyRegistration({
            app: observed.app,
            token: observed.token,
            authenticator,
            initialized: first,
            origin: ORIGIN,
          }),
          verifyRegistration({
            app: observed.app,
            token: observed.token,
            authenticator,
            initialized: second,
            origin: ORIGIN,
          }),
        ])

        // Then
        expect(responses.map((response) => response.statusCode).sort()).toEqual([200, 409])
        const loserIndex = responses.findIndex((response) => response.statusCode === 409)
        const winnerIndex = responses.findIndex((response) => response.statusCode === 200)
        const loser = [first, second][loserIndex]
        const winner = [first, second][winnerIndex]
        if (loser === undefined) throw new TypeError("Expected one conflicting response")
        if (winner === undefined) throw new TypeError("Expected one successful response")
        expect(responses[loserIndex]?.json()).toEqual(DUPLICATE_CONTRACT)
        expect(inMemoryCredentialCount(observed, authenticator.credentialId)).toBe(1)
        expect(inMemoryChallengeConsumed(observed, winner.challenge)).toBe(true)
        expect(inMemoryChallengeConsumed(observed, loser.challenge)).toBe(false)

        const retry = await verifyRegistration({
          app: observed.app,
          token: observed.token,
          authenticator,
          initialized: loser,
          origin: ORIGIN,
        })
        expect(retry.statusCode).toBe(409)
        expect(retry.json()).toEqual(DUPLICATE_CONTRACT)
        expect(inMemoryCredentialCount(observed, authenticator.credentialId)).toBe(1)
        expect(inMemoryChallengeConsumed(observed, loser.challenge)).toBe(false)

        const unrelated = await initWallet(observed.app, observed.token)
        expect(unrelated.walletId).not.toBe(first.walletId)
        expect(unrelated.walletId).not.toBe(second.walletId)
        expect(inMemoryChallengeConsumed(observed, unrelated.challenge)).toBe(false)
      } finally {
        await observed.app.close()
      }
    }
  }, 30_000)
})
