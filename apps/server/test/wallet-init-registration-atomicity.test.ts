import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import type { Database } from "../src/db/schema.ts"
import { createServer } from "../src/server.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import {
  challengeConsumedStates,
  createPostgresRegistrationApp,
  DUPLICATE_CONTRACT,
  dropChallengeInsertFailure,
  dropCredentialInsertFailure,
  expectChallengeConsumed,
  expectCredentialCount,
  expectRowCount,
  initWallet,
  installChallengeInsertFailure,
  installCredentialInsertFailure,
  issueBearer,
  rowCount,
  verifyRegistration,
} from "./helpers/wallet-registration-atomicity-fixture.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"
import { seedUsers } from "./repositories/repository-fixtures.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "./schema/postgres-test-harness.ts"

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

describe("wallet-init-registration atomicity", () => {
  it("Given a duplicate WebAuthn credential id When Postgres registration verifies another wallet Then HTTP 409 is stable and the failed challenge remains reusable", async () => {
    // Given
    const { app, token } = await createPostgresRegistrationApp({
      database,
      rpId: RP_ID,
      origin: ORIGIN,
    })
    const authenticator = createTestAuthenticator(RP_ID)
    const first = await initWallet(app, token)
    const firstVerify = await verifyRegistration({
      app,
      token,
      authenticator,
      initialized: first,
      origin: ORIGIN,
    })
    const second = await initWallet(app, token)

    // When
    const secondVerify = await verifyRegistration({
      app,
      token,
      authenticator,
      initialized: second,
      origin: ORIGIN,
    })

    // Then
    expect(firstVerify.statusCode).toBe(200)
    expect(secondVerify.statusCode).toBe(409)
    expect(secondVerify.json()).toEqual(DUPLICATE_CONTRACT)
    expect(JSON.stringify(secondVerify.json())).not.toMatch(/23505|duplicate key|webauthn_/u)
    await expectChallengeConsumed({ database, challenge: first.challenge, expected: true })
    await expectChallengeConsumed({ database, challenge: second.challenge, expected: false })
    await expectCredentialCount({
      database,
      webAuthnCredentialId: authenticator.credentialId,
      expected: 1,
    })
    await app.close()
  })

  it("Given two concurrent Postgres registrations for one authenticator When both verify different wallets Then one wins and one typed conflict rolls back", async () => {
    // Given
    const { app, token } = await createPostgresRegistrationApp({
      database,
      rpId: RP_ID,
      origin: ORIGIN,
    })
    const authenticator = createTestAuthenticator(RP_ID)
    const first = await initWallet(app, token)
    const second = await initWallet(app, token)

    // When
    const responses = await Promise.all([
      verifyRegistration({ app, token, authenticator, initialized: first, origin: ORIGIN }),
      verifyRegistration({ app, token, authenticator, initialized: second, origin: ORIGIN }),
    ])

    // Then
    expect(responses.map((response) => response.statusCode).sort()).toEqual([200, 409])
    const conflict = responses.find((response) => response.statusCode === 409)
    expect(conflict?.json()).toEqual(DUPLICATE_CONTRACT)
    expect(JSON.stringify(conflict?.json())).not.toMatch(/23505|duplicate key|webauthn_/u)
    const challengeStates = await challengeConsumedStates(database, [
      first.challenge,
      second.challenge,
    ])
    expect(challengeStates.filter(Boolean)).toHaveLength(1)
    await expectCredentialCount({
      database,
      webAuthnCredentialId: authenticator.credentialId,
      expected: 1,
    })
    await app.close()
  })

  it("Given challenge insert fails after wallet insert When Postgres wallet init runs Then no orphan wallet is committed", async () => {
    // Given
    const { app, token } = await createPostgresRegistrationApp({
      database,
      rpId: RP_ID,
      origin: ORIGIN,
    })
    const walletCountBefore = await rowCount(database, "wallets")
    const challengeCountBefore = await rowCount(database, "webauthn_challenges")
    await installChallengeInsertFailure(database)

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
      await expectRowCount({ database, table: "wallets", expected: walletCountBefore })
      await expectRowCount({
        database,
        table: "webauthn_challenges",
        expected: challengeCountBefore,
      })
    } finally {
      await dropChallengeInsertFailure(database)
      await app.close()
    }
  })

  it("Given credential insert fails after challenge consume When Postgres registration verify runs Then challenge and credential writes roll back", async () => {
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

  it("Given a duplicate WebAuthn credential id When in-memory registration retries after conflict Then the challenge is not consumed by the conflict", async () => {
    // Given
    const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
    const provider = new InMemoryAuthSessionProvider()
    const app = createServer({
      mode: "development",
      sessionProvider: provider,
      devSessionIssuer: provider,
      clock,
    })
    const token = await issueBearer(provider, clock)
    const authenticator = createTestAuthenticator(RP_ID)
    const first = await initWallet(app, token)
    await verifyRegistration({ app, token, authenticator, initialized: first, origin: ORIGIN })
    const second = await initWallet(app, token)

    // When
    const conflict = await verifyRegistration({
      app,
      token,
      authenticator,
      initialized: second,
      origin: ORIGIN,
    })
    const retry = await verifyRegistration({
      app,
      token,
      authenticator,
      initialized: second,
      origin: ORIGIN,
    })

    // Then
    expect(conflict.statusCode).toBe(409)
    expect(conflict.json()).toEqual(DUPLICATE_CONTRACT)
    expect(retry.statusCode).toBe(409)
    expect(retry.json()).toEqual(DUPLICATE_CONTRACT)
    await app.close()
  })
})
