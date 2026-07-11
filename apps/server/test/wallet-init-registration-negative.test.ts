import { afterEach, describe, expect, it } from "vitest"
import {
  createTodo7TestApp,
  initWallet,
  issueBearer,
  ORIGIN,
  RP_ID,
  validRegistrationPayload,
} from "./helpers/wallet-init-registration-fixture.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"

describe("wallet-init-registration negative", () => {
  const servers: { close(): Promise<void> }[] = []

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => server.close()))
  })

  it("Given another user's initializing wallet When registration verify is requested Then HTTP 404 hides the wallet", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)
    const aliceToken = await issueBearer(app, "user_alice")
    const bobToken = await issueBearer(app, "user_bob")
    const initBody = await initWallet(app, aliceToken, "Alice phone")

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${bobToken}` },
      payload: validRegistrationPayload({
        walletId: initBody.walletId,
        challenge: initBody.registrationOptions.challenge,
        deviceName: "Bob phone",
        clientObservedPrfEnabled: false,
      }),
    })

    // Then
    expect(response.statusCode).toBe(404)
    expect(response.json()).toMatchObject({ error: { code: "wallet_not_found" } })
  })

  it("Given another user's initializing wallet and malformed WebAuthn payload When registration verify is requested Then ownership 404 wins before WebAuthn validation", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)
    const aliceToken = await issueBearer(app, "user_alice")
    const bobToken = await issueBearer(app, "user_bob")
    const initBody = await initWallet(app, aliceToken, "Alice phone")

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${bobToken}` },
      payload: {
        walletId: initBody.walletId,
        deviceName: "Bob phone",
        registrationResponse: { malformed: true },
        clientObservedPrfEnabled: true,
      },
    })

    // Then
    expect(response.statusCode).toBe(404)
    expect(response.json()).toMatchObject({ error: { code: "wallet_not_found" } })
  })

  it("Given a consumed registration challenge When the registration is replayed Then HTTP 409 rejects it", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)
    const token = await issueBearer(app, "user_alice")
    const initBody = await initWallet(app, token, "iPhone 16 Pro")
    const responsePayload = validRegistrationPayload({
      walletId: initBody.walletId,
      challenge: initBody.registrationOptions.challenge,
      deviceName: "iPhone 16 Pro",
    })
    await app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${token}` },
      payload: responsePayload,
    })

    // When
    const replay = await app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${token}` },
      payload: responsePayload,
    })

    // Then
    expect(replay.statusCode).toBe(409)
    expect(replay.json()).toMatchObject({ error: { code: "challenge_reused" } })
  })

  it("Given an expired registration challenge When registration verify is requested Then HTTP 409 rejects stale state", async () => {
    // Given
    const { app, clock } = createTodo7TestApp()
    servers.push(app)
    const token = await issueBearer(app, "user_alice")
    const initBody = await initWallet(app, token, "iPhone 16 Pro")
    clock.advanceBy(120_001)

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${token}` },
      payload: validRegistrationPayload({
        walletId: initBody.walletId,
        challenge: initBody.registrationOptions.challenge,
        deviceName: "iPhone 16 Pro",
        clientObservedPrfEnabled: false,
      }),
    })

    // Then
    expect(response.statusCode).toBe(409)
    expect(response.json()).toMatchObject({ error: { code: "challenge_expired" } })
  })

  it("Given PRF result bytes in registration extensions When registration verify is requested Then HTTP 400 rejects without reflection", async () => {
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
      payload: {
        walletId: initBody.walletId,
        deviceName: "iPhone 16 Pro",
        registrationResponse: createTestAuthenticator(RP_ID).registrationResponse({
          challenge: initBody.registrationOptions.challenge,
          origin: ORIGIN,
          clientExtensionResults: { prf: { results: { first: "PRF_SECRET_SENTINEL" } } },
        }),
        clientObservedPrfEnabled: true,
      },
    })

    // Then
    expect(response.statusCode).toBe(400)
    expect(JSON.stringify(response.json())).not.toContain("PRF_SECRET_SENTINEL")
  })

  it.each([
    "walletDEK",
    "recoverySecret",
    "kek",
  ])("Given forbidden secret key %s anywhere in registration input When verify is requested Then HTTP 400 rejects before processing", async (forbiddenKey) => {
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
      payload: {
        ...validRegistrationPayload({
          walletId: initBody.walletId,
          challenge: initBody.registrationOptions.challenge,
          deviceName: "iPhone 16 Pro",
          clientObservedPrfEnabled: false,
        }),
        nested: { [forbiddenKey]: "SECRET_SENTINEL" },
      },
    })

    // Then
    expect(response.statusCode).toBe(400)
    expect(response.json()).toMatchObject({ error: { code: "forbidden_server_secret" } })
    expect(JSON.stringify(response.json())).not.toContain("SECRET_SENTINEL")
  })
})
