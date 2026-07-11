import Fastify from "fastify"
import { afterEach, describe, expect, it } from "vitest"
import { UserIdSchema } from "../../../packages/protocol/src/ids.ts"
import {
  authSessionPreHandler,
  installAuthSessionRequestDecoration,
  requireAuthSession,
} from "../src/auth/auth-session-middleware.ts"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import { userOwnership } from "../src/auth/user-ownership.ts"
import { createServer } from "../src/server.ts"
import { FakeClock } from "./helpers/fake-clock.ts"

describe("auth-session-negative", () => {
  const servers: { close(): Promise<void> }[] = []

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => server.close()))
  })

  it("Given no bearer credential When a protected endpoint is requested Then HTTP 401 identifies the missing bearer", async () => {
    // Given
    const app = createServer({
      mode: "test",
      sessionProvider: new InMemoryAuthSessionProvider(),
      clock: new FakeClock(1_000),
    })
    servers.push(app)

    // When
    const response = await app.inject({ method: "GET", url: "/v1/auth/session" })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_bearer_required", message: "Bearer authentication is required" },
    })
  })

  it.each([
    "Basic token",
    "bearer token",
    "Bearer",
    "Bearer  token",
    "Bearer token suffix",
  ])("Given malformed Authorization %s When a protected endpoint is requested Then HTTP 401 rejects its grammar", async (authorization) => {
    // Given
    const app = createServer({
      mode: "test",
      sessionProvider: new InMemoryAuthSessionProvider(),
      clock: new FakeClock(1_000),
    })
    servers.push(app)

    // When
    const response = await app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization },
    })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_bearer_malformed", message: "Bearer authentication is malformed" },
    })
  })

  it("Given an expired session When its bearer is presented Then HTTP 401 identifies expiration", async () => {
    // Given
    const clock = new FakeClock(10_000)
    const provider = new InMemoryAuthSessionProvider()
    const issued = await provider.issueDevSession({
      userId: UserIdSchema.parse("user_alice"),
      expiresAtMs: 9_999,
    })
    const app = createServer({ mode: "test", sessionProvider: provider, clock })
    servers.push(app)

    // When
    const response = await app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${issued.token}` },
    })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_session_expired", message: "Authentication session has expired" },
    })
  })

  it("Given a well-formed but unknown bearer When a protected endpoint is requested Then HTTP 401 rejects the session", async () => {
    // Given
    const app = createServer({
      mode: "test",
      sessionProvider: new InMemoryAuthSessionProvider(),
      clock: new FakeClock(1_000),
    })
    servers.push(app)

    // When
    const response = await app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${"A".repeat(43)}` },
    })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_session_invalid", message: "Authentication session is invalid" },
    })
  })

  it("Given a revoked session When its bearer is presented Then HTTP 401 fails closed without session data", async () => {
    // Given
    const provider = {
      async resolveSession(): Promise<{ readonly kind: "revoked" }> {
        return { kind: "revoked" }
      },
      async issueDevSession(): Promise<never> {
        throw new TypeError("revoked-session provider cannot issue sessions")
      },
    }
    const app = createServer({
      mode: "test",
      sessionProvider: provider,
      clock: new FakeClock(1_000),
    })
    servers.push(app)

    // When
    const response = await app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${"A".repeat(43)}` },
    })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_session_revoked", message: "Authentication session was revoked" },
    })
  })

  it("Given production mode When dev session issuance is requested Then the route does not exist", async () => {
    // Given
    const app = createServer({
      mode: "production",
      sessionProvider: new InMemoryAuthSessionProvider(),
      clock: new FakeClock(1_000),
    })
    servers.push(app)

    // When
    const response = await app.inject({
      method: "POST",
      url: "/v1/dev/sessions",
      payload: { userId: "user_alice", ttlSeconds: 60 },
    })

    // Then
    expect(response.statusCode).toBe(404)
  })

  it("Given user A's bearer When an ownership-bound user B resource is requested Then HTTP 403 rejects cross-user access", async () => {
    // Given
    const clock = new FakeClock(10_000)
    const provider = new InMemoryAuthSessionProvider()
    const issued = await provider.issueDevSession({
      userId: UserIdSchema.parse("user_alice"),
      expiresAtMs: 20_000,
    })
    const app = Fastify()
    installAuthSessionRequestDecoration(app)
    app.get<{ Params: { userId: string } }>(
      "/owned/:userId",
      { preHandler: authSessionPreHandler({ provider, clock }) },
      async (request, reply) => {
        const ownership = userOwnership(
          requireAuthSession(request),
          UserIdSchema.parse(request.params.userId),
        )
        if (!ownership.allowed) {
          return reply
            .code(403)
            .send({ error: { code: ownership.code, message: "Resource belongs to another user" } })
        }
        return reply.code(200).send({ userId: ownership.userId })
      },
    )
    servers.push(app)

    // When
    const response = await app.inject({
      method: "GET",
      url: "/owned/user_bob",
      headers: { authorization: `Bearer ${issued.token}` },
    })

    // Then
    expect(response.statusCode).toBe(403)
    expect(response.json()).toEqual({
      error: { code: "user_ownership_denied", message: "Resource belongs to another user" },
    })
  })
})
