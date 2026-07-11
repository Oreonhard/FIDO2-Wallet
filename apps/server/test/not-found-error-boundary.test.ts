import { afterEach, describe, expect, it } from "vitest"
import {
  createTodo7TestApp,
  initWallet,
  issueBearer,
  validRegistrationPayload,
} from "./helpers/wallet-init-registration-fixture.ts"

const GENERIC_404_CONTRACT = {
  error: { code: "not_found", message: "Resource was not found" },
} as const

const RAW_PATH_SENTINEL = "RAW_PATH_SENTINEL"
const RAW_QUERY_SENTINEL = "RAW_QUERY_SENTINEL"
const RAW_BODY_SENTINEL = "RAW_BODY_SENTINEL"
const RAW_HEADER_SENTINEL = "RAW_HEADER_SENTINEL"
const MALFORMED_QUERY_SENTINEL = "MALFORMED_QUERY_SENTINEL"

describe("default not-found error boundary", () => {
  const servers: { close(): Promise<void> }[] = []

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => server.close()))
  })

  it("Given an unknown GET with path query and header sentinels When requested Then generic 404 does not echo request data", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)

    // When
    const response = await app.inject({
      method: "GET",
      url: `/${RAW_PATH_SENTINEL}?token=${RAW_QUERY_SENTINEL}`,
      headers: { "x-secret-sentinel": RAW_HEADER_SENTINEL },
    })

    // Then
    expect(response.statusCode).toBe(404)
    expect(response.json()).toEqual(GENERIC_404_CONTRACT)
    expect(response.body).not.toContain(RAW_PATH_SENTINEL)
    expect(response.body).not.toContain(RAW_QUERY_SENTINEL)
    expect(response.body).not.toContain(RAW_HEADER_SENTINEL)
  })

  it("Given an unknown POST with body sentinel When requested Then generic 404 does not echo request data", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)

    // When
    const response = await app.inject({
      method: "POST",
      url: `/${RAW_PATH_SENTINEL}`,
      payload: { secret: RAW_BODY_SENTINEL },
    })

    // Then
    expect(response.statusCode).toBe(404)
    expect(response.json()).toEqual(GENERIC_404_CONTRACT)
    expect(response.body).not.toContain(RAW_PATH_SENTINEL)
    expect(response.body).not.toContain(RAW_BODY_SENTINEL)
  })

  it("Given an unknown malformed query with sentinel When requested Then generic 404 does not echo query data", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)

    // When
    const response = await app.inject({
      method: "GET",
      url: `/${RAW_PATH_SENTINEL}?malformed=%E0%A4%A&token=${MALFORMED_QUERY_SENTINEL}`,
    })

    // Then
    expect(response.statusCode).toBe(404)
    expect(response.json()).toEqual(GENERIC_404_CONTRACT)
    expect(response.body).not.toContain(RAW_PATH_SENTINEL)
    expect(response.body).not.toContain(MALFORMED_QUERY_SENTINEL)
  })

  it("Given another user's initializing wallet When registration verify is requested Then typed wallet 404 is preserved", async () => {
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
      }),
    })

    // Then
    expect(response.statusCode).toBe(404)
    expect(response.json()).toEqual({
      error: { code: "wallet_not_found", message: "Wallet was not found" },
    })
  })

  it("Given a missing wallet When registration verify is requested Then typed wallet 404 is preserved", async () => {
    // Given
    const { app } = createTodo7TestApp()
    servers.push(app)
    const token = await issueBearer(app, "user_alice")

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${token}` },
      payload: {
        walletId: "wallet_missing",
        deviceName: "Alice phone",
      },
    })

    // Then
    expect(response.statusCode).toBe(404)
    expect(response.json()).toEqual({
      error: { code: "wallet_not_found", message: "Wallet was not found" },
    })
  })
})
