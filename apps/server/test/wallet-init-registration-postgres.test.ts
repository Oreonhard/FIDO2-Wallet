import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { UserIdSchema } from "../../../packages/protocol/src/ids.ts"
import {
  RegistrationVerifyResponseSchema,
  WalletInitResponseSchema,
} from "../../../packages/protocol/src/schemas.ts"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import type { Database } from "../src/db/schema.ts"
import { createServer } from "../src/server.ts"
import { createPostgresWalletRegistrationService } from "../src/wallet-registration/postgres.ts"
import { createRpConfig } from "../src/webauthn/rp-config.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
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

describe("wallet-init-registration postgres", () => {
  it("Given real Postgres repositories When init and registration verify run Then initializing wallet and metadata-only credential are persisted", async () => {
    // Given
    const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
    const provider = new InMemoryAuthSessionProvider()
    const rpConfig = createRpConfig({
      rpName: "PRF Wallet",
      rpIds: [RP_ID],
      origins: [ORIGIN],
    })
    const app = createServer({
      mode: "test",
      sessionProvider: provider,
      clock,
      walletRegistration: {
        service: createPostgresWalletRegistrationService({ database, clock, rpConfig }),
      },
    })
    const issued = await provider.issueDevSession({
      userId: UserIdSchema.parse("user_alice"),
      expiresAtMs: clock.nowMs() + 600_000,
    })
    const authenticator = createTestAuthenticator(RP_ID)

    // When
    const initResponse = await app.inject({
      method: "POST",
      url: "/v1/wallets/init",
      headers: { authorization: `Bearer ${issued.token}` },
      payload: { purpose: "wallet_create", deviceName: "iPhone 16 Pro" },
    })
    const initBody = WalletInitResponseSchema.parse(initResponse.json())
    const verifyResponse = await app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${issued.token}` },
      payload: {
        walletId: initBody.walletId,
        deviceName: "iPhone 16 Pro",
        registrationResponse: authenticator.registrationResponse({
          challenge: initBody.registrationOptions.challenge,
          origin: ORIGIN,
          clientExtensionResults: { prf: { enabled: true } },
        }),
        clientObservedPrfEnabled: true,
      },
    })

    // Then
    expect(initResponse.statusCode).toBe(200)
    expect(verifyResponse.statusCode).toBe(200)
    const verifyBody = RegistrationVerifyResponseSchema.parse(verifyResponse.json())
    const wallet = await database
      .selectFrom("wallets")
      .select(["user_id", "wallet_version", "status", "encrypted_blob"])
      .where("id", "=", initBody.walletId)
      .executeTakeFirstOrThrow()
    const credential = await database
      .selectFrom("webauthn_credentials")
      .select([
        "user_id",
        "public_key_cose",
        "sign_count",
        "device_name",
        "prf_enabled_client_observed",
        "prf_self_test_passed",
      ])
      .where("id", "=", verifyBody.credentialId)
      .executeTakeFirstOrThrow()
    expect(wallet).toEqual({
      user_id: "user_alice",
      wallet_version: 1,
      status: "initializing",
      encrypted_blob: null,
    })
    expect(credential.user_id).toBe("user_alice")
    expect(credential.public_key_cose.byteLength).toBeGreaterThan(0)
    expect(Number(credential.sign_count)).toBe(0)
    expect(credential.device_name).toBe("iPhone 16 Pro")
    expect(credential.prf_enabled_client_observed).toBe(true)
    expect(credential.prf_self_test_passed).toBe(false)
    await app.close()
  })
})
