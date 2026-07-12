import type { FastifyInstance } from "fastify"
import type { Kysely } from "kysely"
import type { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { Database } from "../../src/db/schema.ts"
import { createPostgresPairingService } from "../../src/pairing/postgres.ts"
import { createServer } from "../../src/server.ts"
import { createPostgresRecoveryWrappingService } from "../../src/services/recovery-postgres.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import type { FakeClock } from "./fake-clock.ts"
import { ORIGIN, RP_ID } from "./phase-05-wave1-constants.ts"

export * from "./phase-05-wave1-constants.ts"
export { fakeRecentAssertion, seedActiveWallet } from "./phase-05-wave1-seed.ts"
export {
  keyWrapping,
  recoveryWrapping,
  rotatedRecoveryWrapping,
} from "./phase-05-wave1-wrappings.ts"

export function createPostgresFeatureApp(input: {
  readonly database: Kysely<Database>
  readonly clock: FakeClock
  readonly auth: InMemoryAuthSessionProvider
}): FastifyInstance {
  const rpConfig = createRpConfig({
    rpName: "PRF Wallet",
    rpIds: [RP_ID],
    origins: [ORIGIN],
  })
  return createServer({
    mode: "test",
    sessionProvider: input.auth,
    clock: input.clock,
    recovery: {
      service: createPostgresRecoveryWrappingService({
        database: input.database,
        clock: input.clock,
        rpConfig,
      }),
    },
    pairing: {
      service: createPostgresPairingService({
        database: input.database,
        clock: input.clock,
        rpConfig,
      }),
    },
  })
}
