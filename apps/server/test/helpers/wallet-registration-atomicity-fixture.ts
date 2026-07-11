import type { FastifyInstance } from "fastify"
import type { Kysely } from "kysely"
import { sql } from "kysely"
import { expect } from "vitest"
import { UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { WalletInitResponseSchema } from "../../../../packages/protocol/src/schemas.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { Database } from "../../src/db/schema.ts"
import { createServer } from "../../src/server.ts"
import { createPostgresWalletRegistrationService } from "../../src/wallet-registration/postgres.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import { FakeClock } from "./fake-clock.ts"
import type { TestAuthenticator } from "./webauthn-fixture.ts"

export const DUPLICATE_CONTRACT = {
  error: { code: "credential_id_collision", message: "Credential ID collision" },
} as const

export type InitializedWallet = {
  readonly walletId: string
  readonly challenge: string
}

export type AtomicityHarness = {
  readonly database: Kysely<Database>
  readonly rpId: string
  readonly origin: string
}

export async function createPostgresRegistrationApp(
  harness: AtomicityHarness,
): Promise<{ readonly app: FastifyInstance; readonly token: string }> {
  const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const provider = new InMemoryAuthSessionProvider()
  const rpConfig = createRpConfig({
    rpName: "PRF Wallet",
    rpIds: [harness.rpId],
    origins: [harness.origin],
  })
  const app = createServer({
    mode: "test",
    sessionProvider: provider,
    clock,
    walletRegistration: {
      service: createPostgresWalletRegistrationService({
        database: harness.database,
        clock,
        rpConfig,
      }),
    },
  })
  return { app, token: await issueBearer(provider, clock) }
}

export async function issueBearer(
  provider: InMemoryAuthSessionProvider,
  clock: FakeClock,
): Promise<string> {
  const issued = await provider.issueDevSession({
    userId: UserIdSchema.parse("user_alice"),
    expiresAtMs: clock.nowMs() + 600_000,
  })
  return issued.token
}

export async function initWallet(app: FastifyInstance, token: string): Promise<InitializedWallet> {
  const response = await app.inject({
    method: "POST",
    url: "/v1/wallets/init",
    headers: { authorization: `Bearer ${token}` },
    payload: { purpose: "wallet_create", deviceName: "iPhone 16 Pro" },
  })
  const body = WalletInitResponseSchema.parse(response.json())
  return { walletId: body.walletId, challenge: body.registrationOptions.challenge }
}

export async function verifyRegistration(input: {
  readonly app: FastifyInstance
  readonly token: string
  readonly authenticator: TestAuthenticator
  readonly initialized: InitializedWallet
  readonly origin: string
}) {
  return input.app.inject({
    method: "POST",
    url: "/v1/webauthn/registration/verify",
    headers: { authorization: `Bearer ${input.token}` },
    payload: {
      walletId: input.initialized.walletId,
      deviceName: "iPhone 16 Pro",
      registrationResponse: input.authenticator.registrationResponse({
        challenge: input.initialized.challenge,
        origin: input.origin,
        clientExtensionResults: { prf: { enabled: true } },
      }),
      clientObservedPrfEnabled: true,
    },
  })
}

export async function rowCount(
  database: Kysely<Database>,
  table: "wallets" | "webauthn_challenges",
): Promise<number> {
  const row = await database
    .selectFrom(table)
    .select((expression) => expression.fn.countAll<string>().as("count"))
    .executeTakeFirstOrThrow()
  return Number(row.count)
}

export async function expectRowCount(input: {
  readonly database: Kysely<Database>
  readonly table: "wallets" | "webauthn_challenges"
  readonly expected: number
}): Promise<void> {
  expect(await rowCount(input.database, input.table)).toBe(input.expected)
}

export async function expectCredentialCount(input: {
  readonly database: Kysely<Database>
  readonly webAuthnCredentialId: string
  readonly expected: number
}): Promise<void> {
  const row = await input.database
    .selectFrom("webauthn_credentials")
    .select((expression) => expression.fn.countAll<string>().as("count"))
    .where("webauthn_credential_id", "=", input.webAuthnCredentialId)
    .executeTakeFirstOrThrow()
  expect(Number(row.count)).toBe(input.expected)
}

export async function challengeConsumedStates(
  database: Kysely<Database>,
  challenges: readonly string[],
): Promise<readonly boolean[]> {
  const rows = await database
    .selectFrom("webauthn_challenges")
    .select(["challenge", "consumed_at"])
    .where("challenge", "in", [...challenges])
    .orderBy("challenge", "asc")
    .execute()
  return rows.map((row) => row.consumed_at !== null)
}

export async function expectChallengeConsumed(input: {
  readonly database: Kysely<Database>
  readonly challenge: string
  readonly expected: boolean
}): Promise<void> {
  const states = await challengeConsumedStates(input.database, [input.challenge])
  expect(states).toEqual([input.expected])
}

export async function installChallengeInsertFailure(database: Kysely<Database>): Promise<void> {
  await sql`
    create function todo7_fail_challenge_insert()
    returns trigger
    language plpgsql
    as $function$
    begin
      raise exception 'todo7 challenge insert failure';
    end;
    $function$
  `.execute(database)
  await sql`
    create trigger todo7_fail_challenge_insert
    before insert on webauthn_challenges
    for each row execute function todo7_fail_challenge_insert()
  `.execute(database)
}

export async function dropChallengeInsertFailure(database: Kysely<Database>): Promise<void> {
  await sql`drop trigger if exists todo7_fail_challenge_insert on webauthn_challenges`.execute(
    database,
  )
  await sql`drop function if exists todo7_fail_challenge_insert()`.execute(database)
}

export async function installCredentialInsertFailure(database: Kysely<Database>): Promise<void> {
  await sql`
    create function todo7_fail_credential_insert()
    returns trigger
    language plpgsql
    as $function$
    begin
      raise exception 'todo7 credential insert failure';
    end;
    $function$
  `.execute(database)
  await sql`
    create trigger todo7_fail_credential_insert
    after insert on webauthn_credentials
    for each row execute function todo7_fail_credential_insert()
  `.execute(database)
}

export async function dropCredentialInsertFailure(database: Kysely<Database>): Promise<void> {
  await sql`drop trigger if exists todo7_fail_credential_insert on webauthn_credentials`.execute(
    database,
  )
  await sql`drop function if exists todo7_fail_credential_insert()`.execute(database)
}
