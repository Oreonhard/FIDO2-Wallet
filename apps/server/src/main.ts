import process from "node:process"
import type { FastifyInstance } from "fastify"
import { InMemoryAuthSessionProvider } from "./auth/auth-session-provider.ts"
import { PostgresAuthSessionProvider } from "./auth/postgres-auth-session-provider.ts"
import { loadServerConfig, type ServerConfig } from "./config.ts"
import { createDatabase } from "./db/database.ts"
import { createPostgresPairingService } from "./pairing/postgres.ts"
import { AuthSessionsRepository } from "./repositories/auth-sessions-repository.ts"
import { createServer } from "./server.ts"
import { createServerLifecycle } from "./server-lifecycle.ts"
import { createPostgresCredentialRevokeService } from "./services/credential-revoke-service.ts"
import { createPostgresDekRotationService } from "./services/dek-rotation-service.ts"
import { createPostgresRecoveryWrappingService } from "./services/recovery-postgres.ts"
import { systemClock } from "./time.ts"
import { createPostgresWalletCompletionService } from "./wallet-completion/postgres.ts"
import { createPostgresWalletRegistrationService } from "./wallet-registration/postgres.ts"
import { createPostgresWalletUnlockService } from "./wallet-unlock/postgres.ts"
import { createRpConfig } from "./webauthn/rp-config.ts"

function createConfiguredServer(config: ServerConfig): FastifyInstance {
  switch (config.mode) {
    case "production": {
      const database = createDatabase(config.database)
      const rpConfig = createRpConfig({
        rpName: "PRF Wallet",
        rpIds: ["wallet.example.test"],
        origins: ["https://wallet.example.test"],
      })
      return createServer({
        mode: config.mode,
        sessionProvider: new PostgresAuthSessionProvider(new AuthSessionsRepository(database)),
        walletRegistration: {
          service: createPostgresWalletRegistrationService({
            database,
            clock: systemClock,
            rpConfig,
          }),
        },
        walletCompletion: {
          service: createPostgresWalletCompletionService({
            database,
            clock: systemClock,
            rpConfig,
          }),
        },
        walletUnlock: {
          service: createPostgresWalletUnlockService({
            database,
            clock: systemClock,
            rpConfig,
          }),
        },
        recovery: {
          service: createPostgresRecoveryWrappingService({
            database,
            clock: systemClock,
            rpConfig,
          }),
        },
        pairing: {
          service: createPostgresPairingService({
            database,
            clock: systemClock,
          }),
        },
        credentialRevoke: {
          service: createPostgresCredentialRevokeService({
            database,
            clock: systemClock,
          }),
        },
        rotation: {
          service: createPostgresDekRotationService({
            database,
            rpConfig,
          }),
        },
        clock: systemClock,
        onClose: async () => database.destroy(),
      })
    }
    case "development":
    case "test": {
      const provider = new InMemoryAuthSessionProvider()
      return createServer({
        mode: config.mode,
        sessionProvider: provider,
        devSessionIssuer: provider,
        clock: systemClock,
      })
    }
    default:
      return assertNever(config)
  }
}

const config = loadServerConfig(process.env)
const app = createConfiguredServer(config)
const lifecycle = createServerLifecycle(app)
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, async () => {
    await lifecycle.close()
  })
}

await lifecycle.listen({ host: config.host, port: config.port })

function assertNever(_value: never): never {
  throw new TypeError("Unexpected server mode")
}
