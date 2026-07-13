import type { FastifyInstance } from "fastify"
import type { Kysely } from "kysely"
import {
  DekIdSchema,
  UserIdSchema,
  type WalletId,
  WalletIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  createWalletBlobAad,
  encodeBytesToBase64Url,
} from "../../../../packages/protocol/src/index.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { Database } from "../../src/db/schema.ts"
import { UsersRepository } from "../../src/repositories/users-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import { createServer } from "../../src/server.ts"
import { createPostgresRecoveryWrappingService } from "../../src/services/recovery-postgres.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import { FakeClock } from "./fake-clock.ts"
import { ORIGIN, RP_ID } from "./wallet-init-registration-fixture.ts"

export const RECOVERY_USER_ID = UserIdSchema.parse("user_alice")
export const RECOVERY_OTHER_USER_ID = UserIdSchema.parse("user_bob")
export const RECOVERY_WALLET_ID = WalletIdSchema.parse("wallet_recovery_aad")
export const RECOVERY_DEK_ID = DekIdSchema.parse("dek_todo8")

export async function initializeRecoveryDatabase(database: Kysely<Database>): Promise<void> {
  await new UsersRepository(database).create({ id: RECOVERY_USER_ID })
  await new UsersRepository(database).create({ id: RECOVERY_OTHER_USER_ID })
}

export async function createPostgresRecoveryFixture(database: Kysely<Database>): Promise<{
  readonly app: FastifyInstance
  readonly token: string
  readonly otherToken: string
  readonly walletId: WalletId
}> {
  await database.deleteFrom("webauthn_challenges").execute()
  await database.deleteFrom("wallet_recovery_wrappings").execute()
  await database.deleteFrom("wallet_key_wrappings").execute()
  await database.deleteFrom("webauthn_credentials").execute()
  await database.deleteFrom("wallets").where("id", "=", RECOVERY_WALLET_ID).execute()
  const wallets = new WalletsRepository(database)
  const created = await wallets.create({
    id: RECOVERY_WALLET_ID,
    userId: RECOVERY_USER_ID,
    status: "initializing",
  })
  if (!created) throw new TypeError("wallet fixture was not created")
  const completed = await wallets.completeInitial({
    userId: RECOVERY_USER_ID,
    walletId: RECOVERY_WALLET_ID,
    expectedWalletVersion: 1,
    status: "active",
    ciphertext: {
      encryptedBlob: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM",
      encryptedBlobNonce: "BAQEBAQEBAQEBAQE",
      encryptedBlobAadHash: encodeBytesToBase64Url(
        createWalletBlobAad({
          purpose: "wallet-blob",
          rp_id: RP_ID,
          user_id: RECOVERY_USER_ID,
          wallet_id: RECOVERY_WALLET_ID,
          wallet_version: 1,
          blob_version: 1,
          dek_id: RECOVERY_DEK_ID,
          aead_alg: "AES-GCM-256",
        }).hash,
      ),
      blobVersion: 1,
      aeadAlg: "AES-GCM-256",
      dekId: RECOVERY_DEK_ID,
    },
  })
  if (completed.kind !== "updated") throw new TypeError("wallet fixture was not activated")

  const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const provider = new InMemoryAuthSessionProvider()
  const token = (
    await provider.issueDevSession({
      userId: RECOVERY_USER_ID,
      expiresAtMs: clock.nowMs() + 600_000,
    })
  ).token
  const otherToken = (
    await provider.issueDevSession({
      userId: RECOVERY_OTHER_USER_ID,
      expiresAtMs: clock.nowMs() + 600_000,
    })
  ).token
  const rpConfig = createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] })
  return {
    app: createServer({
      mode: "test",
      sessionProvider: provider,
      clock,
      recovery: { service: createPostgresRecoveryWrappingService({ database, clock, rpConfig }) },
    }),
    token,
    otherToken,
    walletId: RECOVERY_WALLET_ID,
  }
}

export async function recoveryState(database: Kysely<Database>, walletId: WalletId) {
  const wallet = await database
    .selectFrom("wallets")
    .select("wallet_version")
    .where("id", "=", walletId)
    .executeTakeFirstOrThrow()
  const [recovery, credentials, keys, consumed, unconsumed] = await Promise.all([
    database
      .selectFrom("wallet_recovery_wrappings")
      .select((e) => e.fn.countAll<string>().as("count"))
      .where("wallet_id", "=", walletId)
      .executeTakeFirstOrThrow(),
    database
      .selectFrom("webauthn_credentials")
      .select((e) => e.fn.countAll<string>().as("count"))
      .where("user_id", "=", RECOVERY_USER_ID)
      .executeTakeFirstOrThrow(),
    database
      .selectFrom("wallet_key_wrappings")
      .select((e) => e.fn.countAll<string>().as("count"))
      .where("wallet_id", "=", walletId)
      .executeTakeFirstOrThrow(),
    database
      .selectFrom("webauthn_challenges")
      .select((e) => e.fn.countAll<string>().as("count"))
      .where("user_id", "=", RECOVERY_USER_ID)
      .where("consumed_at", "is not", null)
      .executeTakeFirstOrThrow(),
    database
      .selectFrom("webauthn_challenges")
      .select((e) => e.fn.countAll<string>().as("count"))
      .where("user_id", "=", RECOVERY_USER_ID)
      .where("consumed_at", "is", null)
      .executeTakeFirstOrThrow(),
  ])
  return {
    walletVersion: wallet.wallet_version,
    recoveryRows: Number(recovery.count),
    credentialRows: Number(credentials.count),
    keyRows: Number(keys.count),
    consumedChallenges: Number(consumed.count),
    unconsumedChallenges: Number(unconsumed.count),
  }
}
