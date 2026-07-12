import type { FastifyInstance } from "fastify"
import type { Kysely } from "kysely"
import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { Database } from "../../src/db/schema.ts"
import { createServer } from "../../src/server.ts"
import { createPostgresCredentialRevokeService } from "../../src/services/credential-revoke-service.ts"
import { createPostgresDekRotationService } from "../../src/services/dek-rotation-service.ts"
import { createPostgresWalletUnlockService } from "../../src/wallet-unlock/postgres.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import { FakeClock } from "./fake-clock.ts"

export const TODO15_USER = UserIdSchema.parse("user_todo15")
export const TODO15_OTHER_USER = UserIdSchema.parse("user_todo15_other")
export const TODO15_WALLET = WalletIdSchema.parse("wallet_todo15")
export const TODO15_CREDENTIAL = CredentialIdSchema.parse("cred_todo15_primary")
export const TODO15_OTHER_CREDENTIAL = CredentialIdSchema.parse("cred_todo15_secondary")
export const TODO15_DEK = DekIdSchema.parse("dek_todo15_old")
export const TODO15_NEW_DEK = DekIdSchema.parse("dek_todo15_new")
export const HASH_32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
export const NONCE_12 = "AAAAAAAAAAAAAAAA"
export const OLD_BLOB = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
export const NEW_BLOB = "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
export const RP_ID = "wallet.example.test"
export const ORIGIN = "https://wallet.example.test"
export const REVOCATION_LIMITATION =
  "server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"

export type Todo15App = {
  readonly app: FastifyInstance
  readonly token: string
  readonly otherToken: string
}

export async function createTodo15App(database: Kysely<Database>): Promise<Todo15App> {
  const clock = new FakeClock(Date.parse("2030-07-15T00:00:00.000Z"))
  const auth = new InMemoryAuthSessionProvider()
  const rpConfig = createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] })
  const app = createServer({
    mode: "test",
    sessionProvider: auth,
    clock,
    walletUnlock: { service: createPostgresWalletUnlockService({ database, clock, rpConfig }) },
    credentialRevoke: { service: createPostgresCredentialRevokeService({ database, clock }) },
    rotation: { service: createPostgresDekRotationService({ database, rpConfig }) },
  })
  const session = await auth.issueDevSession({
    userId: TODO15_USER,
    expiresAtMs: clock.nowMs() + 600_000,
  })
  const otherSession = await auth.issueDevSession({
    userId: TODO15_OTHER_USER,
    expiresAtMs: clock.nowMs() + 600_000,
  })
  return { app, token: session.token, otherToken: otherSession.token }
}

export function invalidAssertionResponse() {
  return {
    id: "AA",
    rawId: "AA",
    type: "public-key",
    response: {
      clientDataJSON: "AA",
      authenticatorData: "AA",
      signature: "AA",
      userHandle: "AA",
    },
  } as const
}

export async function lifecycleSnapshot(database: Kysely<Database>) {
  const wallet = await database
    .selectFrom("wallets")
    .select(["wallet_version", "dek_id", "encrypted_blob"])
    .where("id", "=", TODO15_WALLET)
    .executeTakeFirstOrThrow()
  const activeKeys = await database
    .selectFrom("wallet_key_wrappings")
    .select(["credential_id", "dek_id", "active"])
    .where("wallet_id", "=", TODO15_WALLET)
    .where("active", "=", true)
    .orderBy("credential_id")
    .execute()
  const activeRecovery = await database
    .selectFrom("wallet_recovery_wrappings")
    .select(["recovery_key_id", "active"])
    .where("wallet_id", "=", TODO15_WALLET)
    .where("active", "=", true)
    .execute()
  return { wallet, activeKeys, activeRecovery }
}
