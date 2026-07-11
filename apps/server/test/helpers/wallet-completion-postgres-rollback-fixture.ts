import type { FastifyInstance } from "fastify"
import type { Kysely } from "kysely"
import { sql } from "kysely"
import { UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { RegistrationVerifyResponseSchema } from "../../../../packages/protocol/src/schemas.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { Database } from "../../src/db/schema.ts"
import { createServer } from "../../src/server.ts"
import { createPostgresWalletCompletionService } from "../../src/wallet-completion/postgres.ts"
import { createPostgresWalletRegistrationService } from "../../src/wallet-registration/postgres.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import { FakeClock } from "./fake-clock.ts"
import {
  completePayload,
  prfInputFor,
  selfTestOptions,
  verifySelfTestWithOptions,
} from "./prf-self-test-complete-fixture.ts"
import {
  initWallet,
  ORIGIN,
  RP_ID,
  validRegistrationPayload,
} from "./wallet-init-registration-fixture.ts"
import { createTestAuthenticator } from "./webauthn-fixture.ts"

export type PreparedTodo8Wallet = {
  readonly app: FastifyInstance
  readonly token: string
  readonly walletId: string
  readonly credentialId: string
  readonly selfTestChallenge: string
  readonly payload: ReturnType<typeof completePayload>
}

export type CompletionRollbackSnapshot = {
  readonly wallet: {
    readonly status: string
    readonly walletVersion: number
    readonly hasEncryptedBlob: boolean
  }
  readonly credential: {
    readonly prfSelfTestPassed: boolean
  }
  readonly challenges: readonly {
    readonly challenge: string
    readonly consumed: boolean
  }[]
  readonly encryptedWalletBlobsCount: number
  readonly credentialKeyWrappingsCount: number
}

export async function prepareSelfTestPassedWallet(
  database: Kysely<Database>,
): Promise<PreparedTodo8Wallet> {
  const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const provider = new InMemoryAuthSessionProvider()
  const rpConfig = createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] })
  const app = createServer({
    mode: "test",
    sessionProvider: provider,
    clock,
    walletRegistration: {
      service: createPostgresWalletRegistrationService({ database, clock, rpConfig }),
    },
    walletCompletion: {
      service: createPostgresWalletCompletionService({ database, clock, rpConfig }),
    },
  })
  const issued = await provider.issueDevSession({
    userId: UserIdSchema.parse("user_alice"),
    expiresAtMs: clock.nowMs() + 600_000,
  })
  const initialized = await initWallet(app, issued.token, "iPhone 16 Pro")
  const authenticator = createTestAuthenticator(RP_ID)
  const registration = await app.inject({
    method: "POST",
    url: "/v1/webauthn/registration/verify",
    headers: { authorization: `Bearer ${issued.token}` },
    payload: {
      ...validRegistrationPayload({
        walletId: initialized.walletId,
        challenge: initialized.registrationOptions.challenge,
        deviceName: "iPhone 16 Pro",
      }),
      registrationResponse: authenticator.registrationResponse({
        challenge: initialized.registrationOptions.challenge,
        origin: ORIGIN,
        clientExtensionResults: { prf: { enabled: true } },
      }),
    },
  })
  const registered = RegistrationVerifyResponseSchema.parse(registration.json())
  const wallet = {
    app,
    token: issued.token,
    walletId: initialized.walletId,
    credentialId: registered.credentialId,
    authenticator,
  }
  const options = await selfTestOptions(wallet)
  await verifySelfTestWithOptions(wallet, options)
  return {
    ...wallet,
    selfTestChallenge: options.challenge,
    payload: completePayload({
      walletId: initialized.walletId,
      credentialId: registered.credentialId,
      prfInput: prfInputFor(options, registered.credentialId),
    }),
  }
}

export async function completionRollbackSnapshot(
  database: Kysely<Database>,
  prepared: PreparedTodo8Wallet,
): Promise<CompletionRollbackSnapshot> {
  const wallet = await database
    .selectFrom("wallets")
    .select(["status", "wallet_version", "encrypted_blob"])
    .where("id", "=", prepared.walletId)
    .executeTakeFirstOrThrow()
  const credential = await database
    .selectFrom("webauthn_credentials")
    .select("prf_self_test_passed")
    .where("id", "=", prepared.credentialId)
    .executeTakeFirstOrThrow()
  const challenges = await database
    .selectFrom("webauthn_challenges")
    .select(["challenge", "consumed_at"])
    .where("challenge", "=", prepared.selfTestChallenge)
    .orderBy("challenge", "asc")
    .execute()
  return {
    wallet: {
      status: wallet.status,
      walletVersion: wallet.wallet_version,
      hasEncryptedBlob: wallet.encrypted_blob !== null,
    },
    credential: { prfSelfTestPassed: credential.prf_self_test_passed },
    challenges: challenges.map((challenge) => ({
      challenge: challenge.challenge,
      consumed: challenge.consumed_at !== null,
    })),
    encryptedWalletBlobsCount: await encryptedWalletBlobsCount(database, prepared.walletId),
    credentialKeyWrappingsCount: await credentialKeyWrappingsCount(database, prepared.walletId),
  }
}

export async function installKeyWrappingInsertFailure(database: Kysely<Database>): Promise<void> {
  await sql`
    create function todo8_fail_key_wrapping_insert()
    returns trigger
    language plpgsql
    as $function$
    begin
      raise exception 'todo8_postgres_late_write_sentinel'
        using errcode = 'P0001',
          constraint = 'todo8_wallet_key_wrapping_constraint',
          table = 'wallet_key_wrappings';
    end;
    $function$
  `.execute(database)
  await sql`
    create trigger todo8_fail_key_wrapping_insert
    before insert on wallet_key_wrappings
    for each row execute function todo8_fail_key_wrapping_insert()
  `.execute(database)
}

export async function dropKeyWrappingInsertFailure(database: Kysely<Database>): Promise<void> {
  await sql`drop trigger if exists todo8_fail_key_wrapping_insert on wallet_key_wrappings`.execute(
    database,
  )
  await sql`drop function if exists todo8_fail_key_wrapping_insert()`.execute(database)
}

async function encryptedWalletBlobsCount(
  database: Kysely<Database>,
  walletId: string,
): Promise<number> {
  const row = await database
    .selectFrom("wallets")
    .select((expression) => expression.fn.countAll<string>().as("count"))
    .where("id", "=", walletId)
    .where("encrypted_blob", "is not", null)
    .executeTakeFirstOrThrow()
  return Number(row.count)
}

async function credentialKeyWrappingsCount(
  database: Kysely<Database>,
  walletId: string,
): Promise<number> {
  const row = await database
    .selectFrom("wallet_key_wrappings")
    .select((expression) => expression.fn.countAll<string>().as("count"))
    .where("wallet_id", "=", walletId)
    .executeTakeFirstOrThrow()
  return Number(row.count)
}
