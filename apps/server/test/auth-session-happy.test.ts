import Fastify from "fastify"
import { afterEach, describe, expect, it } from "vitest"
import { z } from "zod"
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

const issuedSessionSchema = z.strictObject({
  token: z.string().min(1),
  userId: UserIdSchema,
  expiresAt: z.string().datetime(),
})

describe("auth-session-happy", () => {
  const servers: { close(): Promise<void> }[] = []

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => server.close()))
  })

  it("Given explicit development mode When a dev session is issued and presented Then the protected HTTP endpoint returns its user", async () => {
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

    // When
    const issueResponse = await app.inject({
      method: "POST",
      url: "/v1/dev/sessions",
      payload: { userId: "user_alice", ttlSeconds: 60 },
    })
    const issued = issuedSessionSchema.parse(issueResponse.json())
    const protectedResponse = await app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${issued.token}` },
    })

    // Then
    expect(issueResponse.statusCode).toBe(201)
    expect(protectedResponse.statusCode).toBe(200)
    expect(protectedResponse.json()).toEqual({
      userId: "user_alice",
      expiresAt: "2026-07-10T00:01:00.000Z",
    })
  })

  it("Given an authenticated owner When an ownership-bound route is requested Then access succeeds", async () => {
    // Given
    const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
    const provider = new InMemoryAuthSessionProvider()
    const issued = await provider.issueDevSession({
      userId: UserIdSchema.parse("user_alice"),
      expiresAtMs: clock.nowMs() + 60_000,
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
        if (!ownership.allowed) return reply.code(403).send({ error: { code: ownership.code } })
        return reply.code(200).send({ userId: ownership.userId })
      },
    )
    servers.push(app)

    // When
    const response = await app.inject({
      method: "GET",
      url: "/owned/user_alice",
      headers: { authorization: `Bearer ${issued.token}` },
    })

    // Then
    expect(response.statusCode).toBe(200)
    expect(response.json()).toEqual({ userId: "user_alice" })
  })
})
