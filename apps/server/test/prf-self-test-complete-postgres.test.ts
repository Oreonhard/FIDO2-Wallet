import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { UserIdSchema } from "../../../packages/protocol/src/ids.ts"
import {
  PrfSelfTestOptionsResponseSchema,
  RegistrationVerifyResponseSchema,
  WalletCompleteResponseSchema,
  WalletInitResponseSchema,
} from "../../../packages/protocol/src/schemas.ts"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import type { Database } from "../src/db/schema.ts"
import { createServer } from "../src/server.ts"
import { createPostgresWalletCompletionService } from "../src/wallet-completion/postgres.ts"
import { createPostgresWalletRegistrationService } from "../src/wallet-registration/postgres.ts"
import { createRpConfig } from "../src/webauthn/rp-config.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import { completePayload, prfInputFor } from "./helpers/prf-self-test-complete-fixture.ts"
import {
  ORIGIN,
  RP_ID,
  validRegistrationPayload,
} from "./helpers/wallet-init-registration-fixture.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"
import { seedUsers } from "./repositories/repository-fixtures.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "./schema/postgres-test-harness.ts"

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

describe("prf-self-test-complete postgres", () => {
  it("Given a registered wallet When self-test and complete run Then wallet and key wrapping commit atomically", async () => {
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
      walletCompletion: {
        service: createPostgresWalletCompletionService({ database, clock, rpConfig }),
      },
    })
    try {
      const issued = await provider.issueDevSession({
        userId: UserIdSchema.parse("user_alice"),
        expiresAtMs: clock.nowMs() + 600_000,
      })
      const authenticator = createTestAuthenticator(RP_ID)

      const init = await app.inject({
        method: "POST",
        url: "/v1/wallets/init",
        headers: { authorization: `Bearer ${issued.token}` },
        payload: { purpose: "wallet_create", deviceName: "iPhone 16 Pro" },
      })
      const initialized = WalletInitResponseSchema.parse(init.json())
      const registration = await app.inject({
        method: "POST",
        url: "/v1/webauthn/registration/verify",
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          ...validRegistrationPayload({
            walletId: initialized.walletId,
            challenge: initialized.registrationOptions.challenge,
            deviceName: "iPhone 16 Pro",
          }),
          registrationResponse: authenticator.registrationResponse({
            challenge: initialized.registrationOptions.challenge,
            origin: ORIGIN,
            clientExtensionResults: { prf: { enabled: true } },
          }),
        },
      })
      const registered = RegistrationVerifyResponseSchema.parse(registration.json())
      const optionsResponse = await app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/prf-self-test/options`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {},
      })
      const options = PrfSelfTestOptionsResponseSchema.parse(optionsResponse.json())
      const verify = await app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/prf-self-test/verify`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          credentialId: registered.credentialId,
          assertionResponse: authenticator.assertionResponse({
            challenge: options.challenge,
            origin: ORIGIN,
            signCount: 1,
          }),
        },
      })
      const complete = await app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/complete`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: completePayload({
          walletId: initialized.walletId,
          credentialId: registered.credentialId,
          prfInput: prfInputFor(options, registered.credentialId),
        }),
      })

      expect(init.statusCode).toBe(200)
      expect(registration.statusCode).toBe(200)
      expect(optionsResponse.statusCode).toBe(200)
      expect(verify.statusCode).toBe(200)
      expect(complete.statusCode).toBe(200)
      expect(WalletCompleteResponseSchema.parse(complete.json())).toMatchObject({
        walletId: initialized.walletId,
        walletVersion: 1,
      })
      const wallet = await database
        .selectFrom("wallets")
        .select(["status", "wallet_version", "encrypted_blob"])
        .where("id", "=", initialized.walletId)
        .executeTakeFirstOrThrow()
      const wrapping = await database
        .selectFrom("wallet_key_wrappings")
        .select(["wallet_version", "credential_id", "active", "wrapped_dek"])
        .where("wallet_id", "=", initialized.walletId)
        .executeTakeFirstOrThrow()
      expect(wallet).toMatchObject({
        status: "active",
        wallet_version: 1,
        encrypted_blob: "q2xpZW50LWVuY3J5cHRlZC13YWxsZXQtYmxvYg",
      })
      expect(wrapping).toEqual({
        wallet_version: 1,
        credential_id: registered.credentialId,
        active: true,
        wrapped_dek: "d3JhcHBlZC1kZWstY2lwaGVydGV4dC13aXRoLXRhZw",
      })
    } finally {
      await app.close()
    }
  })
})
