import { afterEach, describe, expect, it } from "vitest"
import { z } from "zod"
import { UserIdSchema } from "../../../packages/protocol/src/ids.ts"
import {
  RegistrationVerifyResponseSchema,
  WalletInitResponseSchema,
} from "../../../packages/protocol/src/schemas.ts"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import { createServer } from "../src/server.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import {
  createTodo7TestApp,
  initWallet,
  issueBearer,
  RP_ID,
  validRegistrationPayload,
} from "./helpers/wallet-init-registration-fixture.ts"

const issuedSessionSchema = z.strictObject({
  token: z.string().min(1),
  userId: UserIdSchema,
  expiresAt: z.string().datetime(),
})

describe("wallet-init-registration baseline", () => {
  const servers: { close(): Promise<void> }[] = []

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => server.close()))
  })

  it("Given current auth routes When a dev bearer calls the session endpoint Then the user session is returned", async () => {
    // Given
    const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
    const provider = new InMemoryAuthSessionProvider()
    const app = createServer({
      mode: "development",
      sessionProvider: provider,
      devSessionIssuer: provider,
      clock,
    })
    servers.push(app)
    const issuedResponse = await app.inject({
      method: "POST",
      url: "/v1/dev/sessions",
      payload: { userId: "user_alice", ttlSeconds: 60 },
    })
    const issued = issuedSessionSchema.parse(issuedResponse.json())

    // When
    const response = await app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${issued.token}` },
    })

    // Then
    expect(response.statusCode).toBe(200)
    expect(response.json()).toEqual({
      userId: "user_alice",
      expiresAt: "2026-07-10T00:01:00.000Z",
    })
  })

  it("Given an authenticated user and a device name When wallet init is requested Then an initializing wallet and PRF registration options are returned", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)
    const token = await issueBearer(app, "user_alice")

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/wallets/init",
      headers: { authorization: `Bearer ${token}` },
      payload: { purpose: "wallet_create", deviceName: "iPhone 16 Pro" },
    })

    // Then
    expect(response.statusCode).toBe(200)
    const body = WalletInitResponseSchema.parse(response.json())
    expect(body.walletVersion).toBe(1)
    expect(body.registrationOptions.rp).toEqual({ id: RP_ID, name: "PRF Wallet" })
    expect(body.registrationOptions.pubKeyCredParams.length).toBeGreaterThan(0)
    expect(body.registrationOptions.extensions).toEqual({ prf: {} })
    expect(body.registrationOptions.user.id).not.toContain("alice")
    expect(body.registrationOptions.user.id).not.toBe("user_alice")
    expect(body.registrationOptions.user.name).not.toContain("alice")
    expect(body.registrationOptions.user.displayName).not.toContain("alice")
  })

  it("Given no bearer When wallet init is requested Then HTTP 401 rejects the request", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/wallets/init",
      payload: { purpose: "wallet_create", deviceName: "iPhone 16 Pro" },
    })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_bearer_required", message: "Bearer authentication is required" },
    })
  })

  it.each([
    { name: "missing", payload: { purpose: "wallet_create" } },
    { name: "blank", payload: { purpose: "wallet_create", deviceName: "   " } },
    {
      name: "oversize",
      payload: { purpose: "wallet_create", deviceName: "x".repeat(129) },
    },
  ])("Given a $name deviceName When wallet init is requested Then HTTP 400 rejects it", async (testCase) => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)
    const token = await issueBearer(app, "user_alice")

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/wallets/init",
      headers: { authorization: `Bearer ${token}` },
      payload: testCase.payload,
    })

    // Then
    expect(response.statusCode).toBe(400)
    expect(response.json()).toMatchObject({ error: { code: "invalid_api_payload" } })
  })

  it("Given an initialized wallet and valid passkey registration When registration is verified Then metadata-only credential registration succeeds", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)
    const token = await issueBearer(app, "user_alice")
    const initBody = await initWallet(app, token, "iPhone 16 Pro")

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${token}` },
      payload: validRegistrationPayload({
        walletId: initBody.walletId,
        challenge: initBody.registrationOptions.challenge,
        deviceName: "iPhone 16 Pro",
        clientObservedPrfEnabled: true,
      }),
    })

    // Then
    expect(response.statusCode).toBe(200)
    const body = RegistrationVerifyResponseSchema.parse(response.json())
    expect(body.registered).toBe(true)
    expect(body.prfCapabilityStatus).toBe("client_observed_enabled_unverified_by_server")
  })
})
