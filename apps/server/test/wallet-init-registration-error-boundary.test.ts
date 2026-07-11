import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import type { Database } from "../src/db/schema.ts"
import {
  createPostgresRegistrationApp,
  dropCredentialInsertFailure,
  expectChallengeConsumed,
  expectCredentialCount,
  initWallet,
  installCredentialInsertFailure,
  verifyRegistration,
} from "./helpers/wallet-registration-atomicity-fixture.ts"
import {
  createInjectedWalletInitFailureApp,
  RAW_ERROR_LEAK_PATTERN,
} from "./helpers/wallet-registration-error-boundary-fixture.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"
import { seedUsers } from "./repositories/repository-fixtures.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "./schema/postgres-test-harness.ts"

const GENERIC_500_CONTRACT = {
  error: { code: "internal_server_error", message: "Internal server error" },
} as const
const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
  await seedUsers(database)
})

afterAll(async () => {
  await fixture?.cleanup()
})

describe("wallet init registration unexpected error boundary", () => {
  it("Given an injected service failure When wallet init runs Then the route returns a sanitized generic 500", async () => {
    // Given
    const { app, token } = await createInjectedWalletInitFailureApp()

    try {
      // When
      const response = await app.inject({
        method: "POST",
        url: "/v1/wallets/init",
        headers: { authorization: `Bearer ${token}` },
        payload: { purpose: "wallet_create", deviceName: "iPhone 16 Pro" },
      })

      // Then
      expect(response.statusCode).toBe(500)
      expect(response.json()).toEqual(GENERIC_500_CONTRACT)
      expect(response.body).not.toMatch(RAW_ERROR_LEAK_PATTERN)
    } finally {
      await app.close()
    }
  })

  it("Given a live PostgreSQL P0001 trigger after challenge consume When registration verify runs Then the route returns a sanitized 500 and rolls back writes", async () => {
    // Given
    const { app, token } = await createPostgresRegistrationApp({
      database,
      rpId: RP_ID,
      origin: ORIGIN,
    })
    const authenticator = createTestAuthenticator(RP_ID)
    const initialized = await initWallet(app, token)
    await installCredentialInsertFailure(database)

    try {
      // When
      const response = await verifyRegistration({
        app,
        token,
        authenticator,
        initialized,
        origin: ORIGIN,
      })

      // Then
      expect(response.statusCode).toBe(500)
      expect(response.json()).toEqual(GENERIC_500_CONTRACT)
      expect(response.body).not.toMatch(RAW_ERROR_LEAK_PATTERN)
      await expectChallengeConsumed({ database, challenge: initialized.challenge, expected: false })
      await expectCredentialCount({
        database,
        webAuthnCredentialId: authenticator.credentialId,
        expected: 0,
      })
    } finally {
      await dropCredentialInsertFailure(database)
      await app.close()
    }
  })
})
