import { z } from "zod"
import { UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { WalletInitResponseSchema } from "../../../../packages/protocol/src/schemas.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import { createServer } from "../../src/server.ts"
import { FakeClock } from "./fake-clock.ts"
import { createTestAuthenticator } from "./webauthn-fixture.ts"

export const RP_ID = "wallet.example.test"
export const ORIGIN = "https://wallet.example.test"

const IssuedSessionSchema = z.strictObject({
  token: z.string().min(1),
  userId: UserIdSchema,
  expiresAt: z.string().datetime(),
})

export type TestApp = ReturnType<typeof createServer>

export function createTodo7TestApp(): {
  readonly app: TestApp
  readonly clock: FakeClock
  readonly provider: InMemoryAuthSessionProvider
} {
  const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const provider = new InMemoryAuthSessionProvider()
  return {
    app: createServer({
      mode: "development",
      sessionProvider: provider,
      devSessionIssuer: provider,
      clock,
    }),
    clock,
    provider,
  }
}

export async function issueBearer(app: TestApp, userId: string): Promise<string> {
  const response = await app.inject({
    method: "POST",
    url: "/v1/dev/sessions",
    payload: { userId, ttlSeconds: 600 },
  })
  return IssuedSessionSchema.parse(response.json()).token
}

export async function initWallet(app: TestApp, token: string, deviceName: string) {
  const response = await app.inject({
    method: "POST",
    url: "/v1/wallets/init",
    headers: { authorization: `Bearer ${token}` },
    payload: { purpose: "wallet_create", deviceName },
  })
  return WalletInitResponseSchema.parse(response.json())
}

export function validRegistrationPayload(input: {
  readonly walletId: string
  readonly challenge: string
  readonly deviceName: string
  readonly clientObservedPrfEnabled?: boolean
}) {
  return {
    walletId: input.walletId,
    deviceName: input.deviceName,
    registrationResponse: createTestAuthenticator(RP_ID).registrationResponse({
      challenge: input.challenge,
      origin: ORIGIN,
      clientExtensionResults:
        input.clientObservedPrfEnabled === false ? {} : { prf: { enabled: true } },
    }),
    clientObservedPrfEnabled: input.clientObservedPrfEnabled !== false,
  }
}
