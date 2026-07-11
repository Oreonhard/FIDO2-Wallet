import { createHash } from "node:crypto"
import { createServer as createNetServer } from "node:net"
import type { FastifyInstance } from "fastify"
import { afterEach, describe, expect, it } from "vitest"
import { UserIdSchema } from "../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas } from "../src/db/ids.ts"
import { AuthSessionsRepository } from "../src/repositories/auth-sessions-repository.ts"
import { UsersRepository } from "../src/repositories/users-repository.ts"
import { createServer } from "../src/server.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import { createMigratedTestDatabase } from "./schema/postgres-test-harness.ts"

const SESSION_TOKEN = "P".repeat(43)
const OTHER_TOKEN = "Q".repeat(43)
const SESSION_TOKEN_SHA256 = "2c1a175d38789ac7d9eaedfdfc23a05f50b374294ad6cb59047d45f947fc4592"

type TestResource = {
  readonly app: FastifyInstance
  readonly cleanup: () => Promise<void>
}

type ErrorWithCode = Error & {
  readonly code: string
}

describe("auth-session-postgres", () => {
  const resources: TestResource[] = []

  afterEach(async () => {
    for (const resource of resources.splice(0).reverse()) {
      await resource.app.close()
      await resource.cleanup()
    }
  })

  async function createFixture(options: {
    readonly nowMs: number
    readonly expiresAtMs: number
    readonly revoked: boolean
  }) {
    const { PostgresAuthSessionProvider } = await import(
      "../src/auth/postgres-auth-session-provider.ts"
    )
    const migrated = await createMigratedTestDatabase()
    const users = new UsersRepository(migrated.database)
    const sessions = new AuthSessionsRepository(migrated.database)
    const userId = UserIdSchema.parse("user_postgres_auth")
    const sessionId = DatabaseIdSchemas.authSession.parse("session_postgres_auth")
    const createdAt = new Date(1_000)
    if (!(await users.create({ id: userId }))) throw new TypeError("test user was not created")
    if (
      !(await sessions.create({
        id: sessionId,
        userId,
        tokenHash: createHash("sha256").update(SESSION_TOKEN, "utf8").digest(),
        expiresAt: new Date(options.expiresAtMs),
        createdAt,
      }))
    ) {
      throw new TypeError("test session was not created")
    }
    if (options.revoked && !(await sessions.revoke(userId, sessionId, new Date(2_000)))) {
      throw new TypeError("test session was not revoked")
    }

    const app = createServer({
      mode: "production",
      sessionProvider: new PostgresAuthSessionProvider(sessions),
      clock: new FakeClock(options.nowMs),
      onClose: async () => migrated.database.destroy(),
    })
    resources.push({ app, cleanup: migrated.cleanup })
    return { app, database: migrated.database, userId }
  }

  it("Given the shared token hasher When a token is hashed Then it returns the exact SHA-256 bytes once", async () => {
    // Given
    const { hashSessionToken } = await import("../src/auth/session-token-hash.ts")

    // When
    const digest = hashSessionToken(SESSION_TOKEN)

    // Then
    expect(Buffer.from(digest).toString("hex")).toBe(SESSION_TOKEN_SHA256)
  })

  it("Given a persistent active session When its bearer reaches real middleware Then HTTP 200 returns the branded user", async () => {
    // Given
    const fixture = await createFixture({ nowMs: 3_000, expiresAtMs: 5_000, revoked: false })

    // When
    const response = await fixture.app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${SESSION_TOKEN}` },
    })

    // Then
    expect(response.statusCode).toBe(200)
    expect(response.json()).toEqual({
      userId: fixture.userId,
      expiresAt: new Date(5_000).toISOString(),
    })
  })

  it("Given a persistent revoked session When its bearer reaches real middleware Then HTTP 401 rejects it", async () => {
    // Given
    const fixture = await createFixture({ nowMs: 3_000, expiresAtMs: 5_000, revoked: true })

    // When
    const response = await fixture.app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${SESSION_TOKEN}` },
    })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_session_revoked", message: "Authentication session was revoked" },
    })
  })

  it("Given a persistent expired session When its bearer reaches real middleware Then HTTP 401 rejects it", async () => {
    // Given
    const fixture = await createFixture({ nowMs: 6_000, expiresAtMs: 5_000, revoked: false })

    // When
    const response = await fixture.app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${SESSION_TOKEN}` },
    })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_session_expired", message: "Authentication session has expired" },
    })
  })

  it("Given a different token with the same bearer grammar When middleware resolves it Then HTTP 401 reports invalid", async () => {
    // Given
    const fixture = await createFixture({ nowMs: 3_000, expiresAtMs: 5_000, revoked: false })

    // When
    const response = await fixture.app.inject({
      method: "GET",
      url: "/v1/auth/session",
      headers: { authorization: `Bearer ${OTHER_TOKEN}` },
    })

    // Then
    expect(response.statusCode).toBe(401)
    expect(response.json()).toEqual({
      error: { code: "auth_session_invalid", message: "Authentication session is invalid" },
    })
  })

  it("Given a server owning a real database pool When the server closes Then subsequent database work rejects", async () => {
    // Given
    const fixture = await createFixture({ nowMs: 3_000, expiresAtMs: 5_000, revoked: false })
    await fixture.app.inject({ method: "GET", url: "/v1/auth/session" })

    // When
    await fixture.app.close()

    // Then
    const query = fixture.database.selectFrom("users").select("id").execute()
    await expect(query).rejects.toThrow()
  })

  it("Given an occupied port and established pool When production startup fails Then the original error returns after pool cleanup", async () => {
    // Given
    const { createServerLifecycle } = await import("../src/server-lifecycle.ts")
    const fixture = await createFixture({ nowMs: 3_000, expiresAtMs: 5_000, revoked: false })
    await fixture.database.selectFrom("users").select("id").execute()
    const blocker = createNetServer()
    await listenOnLoopback(blocker, 0)
    const address = blocker.address()
    if (address === null || typeof address === "string") {
      throw new TypeError("Expected a TCP blocker address")
    }

    try {
      const lifecycle = createServerLifecycle(fixture.app)
      let onCloseCount = 0
      let emittedError: ErrorWithCode | undefined
      fixture.app.addHook("onClose", async () => {
        onCloseCount += 1
      })
      fixture.app.server.once("error", (error) => {
        emittedError = requireErrorWithCode(error)
      })

      // When
      const startupError = await captureRejectedError(
        lifecycle.listen({ host: "127.0.0.1", port: address.port }),
      )

      // Then
      if (emittedError === undefined) throw new TypeError("Expected an emitted server error")
      expect(startupError).toBe(emittedError)
      expect(startupError.code).toBe("EADDRINUSE")
      expect(onCloseCount).toBe(1)
      const query = fixture.database.selectFrom("users").select("id").execute()
      await expect(query).rejects.toThrow()
    } finally {
      await closeNetServer(blocker)
    }
  })

  it("Given a successfully started server When close is concurrent and repeated Then one shared close runs exactly once", async () => {
    // Given
    const { createServerLifecycle } = await import("../src/server-lifecycle.ts")
    const fixture = await createFixture({ nowMs: 3_000, expiresAtMs: 5_000, revoked: false })
    const lifecycle = createServerLifecycle(fixture.app)
    const closeStarted = Promise.withResolvers<void>()
    const closeGate = Promise.withResolvers<void>()
    let onCloseCount = 0
    fixture.app.addHook("onClose", async () => {
      onCloseCount += 1
      closeStarted.resolve()
      await closeGate.promise
    })
    await lifecycle.listen({ host: "127.0.0.1", port: 0 })

    try {
      // When
      const firstClose = lifecycle.close()
      const concurrentClose = lifecycle.close()
      await closeStarted.promise
      const repeatedClose = lifecycle.close()
      closeGate.resolve()
      await Promise.all([firstClose, concurrentClose, repeatedClose])
      const completedClose = lifecycle.close()
      await completedClose

      // Then
      expect(concurrentClose).toBe(firstClose)
      expect(repeatedClose).toBe(firstClose)
      expect(completedClose).toBe(firstClose)
      expect(onCloseCount).toBe(1)
    } finally {
      closeGate.resolve()
    }
  })
})

type NetServer = ReturnType<typeof createNetServer>

async function listenOnLoopback(server: NetServer, port: number): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(port, "127.0.0.1", resolve)
  })
}

async function closeNetServer(server: NetServer): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => {
      if (error === undefined) resolve()
      else reject(error)
    })
  })
}

async function captureRejectedError(promise: Promise<unknown>): Promise<ErrorWithCode> {
  try {
    await promise
  } catch (error: unknown) {
    if (!(error instanceof Error)) throw new TypeError("Expected an Error rejection")
    return requireErrorWithCode(error)
  }
  throw new TypeError("Expected the promise to reject")
}

function requireErrorWithCode(error: Error): ErrorWithCode {
  if (!isErrorWithCode(error)) {
    throw new TypeError("Expected an Error with a string code")
  }
  return error
}

function isErrorWithCode(error: Error): error is ErrorWithCode {
  return typeof Reflect.get(error, "code") === "string"
}
