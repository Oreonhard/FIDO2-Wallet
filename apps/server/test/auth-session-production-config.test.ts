import { spawnSync } from "node:child_process"
import { createServer as createNetServer } from "node:net"
import { fileURLToPath } from "node:url"
import { describe, expect, it } from "vitest"

const SERVER_ROOT = fileURLToPath(new URL("../", import.meta.url))
const DEFAULT_TEST_DATABASE_URL = "postgresql://task05:task05@127.0.0.1:55441/prf_wallet_task05"

function productionEnvironment(
  options: { readonly databaseUrl?: string; readonly port?: number } = {},
): NodeJS.ProcessEnv {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(
      ([key]) => key !== "DATABASE_URL" && key !== "DATABASE_SCHEMA",
    ),
  )
  return {
    ...inherited,
    NODE_ENV: "production",
    HOST: "127.0.0.1",
    PORT: String(options.port ?? 0),
    ...(options.databaseUrl === undefined ? {} : { DATABASE_URL: options.databaseUrl }),
  }
}

describe("auth-session-production-config", () => {
  it("Given production without DATABASE_URL When the actual main entrypoint starts Then it exits with a typed safe error", () => {
    // Given
    const environment = productionEnvironment()

    // When
    const result = spawnSync(process.execPath, ["src/main.ts"], {
      cwd: SERVER_ROOT,
      env: environment,
      encoding: "utf8",
      timeout: 2_000,
    })

    // Then
    expect(result.status).not.toBeNull()
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain("Production database configuration is required")
    expect(result.stderr).not.toContain("DATABASE_URL")
  })

  it("Given a malformed secret-bearing DATABASE_URL When production starts Then it exits without reflecting the secret", () => {
    // Given
    const environment = productionEnvironment({
      databaseUrl: "postgresql://user:DB_SECRET@[",
    })

    // When
    const result = spawnSync(process.execPath, ["src/main.ts"], {
      cwd: SERVER_ROOT,
      env: environment,
      encoding: "utf8",
      timeout: 2_000,
    })

    // Then
    expect(result.status).not.toBeNull()
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain("Server environment configuration is invalid")
    expect(result.stderr).not.toContain("DB_SECRET")
  })

  it("Given an occupied port When the actual production main starts Then it exits with EADDRINUSE and leaves no listener", async () => {
    // Given
    const blocker = createNetServer()
    await listenOnLoopback(blocker, 0)
    const address = blocker.address()
    if (address === null || typeof address === "string") {
      throw new TypeError("Expected a TCP blocker address")
    }
    const effectiveDatabaseUrl = process.env["TEST_DATABASE_URL"] ?? DEFAULT_TEST_DATABASE_URL
    const environment = productionEnvironment({
      databaseUrl: effectiveDatabaseUrl,
      port: address.port,
    })

    // When
    const result = spawnSync(process.execPath, ["src/main.ts"], {
      cwd: SERVER_ROOT,
      env: environment,
      encoding: "utf8",
      timeout: 2_000,
    })
    await closeNetServer(blocker)

    // Then
    expect(result.error).toBeUndefined()
    expect(result.status).not.toBeNull()
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain("EADDRINUSE")
    expect(result.stderr).not.toContain(effectiveDatabaseUrl)
    expect(result.stdout).not.toContain(effectiveDatabaseUrl)
    const portProbe = createNetServer()
    await listenOnLoopback(portProbe, address.port)
    await closeNetServer(portProbe)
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
