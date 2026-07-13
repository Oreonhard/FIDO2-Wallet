import type { FastifyInstance } from "fastify"
import type { Kysely } from "kysely"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { RecoveryOptionsResponseSchema } from "../../../../packages/protocol/src/future-schemas.ts"
import type { WalletId } from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import type { Database } from "../../src/db/schema.ts"
import {
  createPostgresRecoveryFixture,
  initializeRecoveryDatabase,
  RECOVERY_DEK_ID,
  RECOVERY_OTHER_USER_ID,
  RECOVERY_USER_ID,
  recoveryState,
} from "../helpers/recovery-canonical-postgres-fixture.ts"
import { recoveryWrappingPayload } from "../helpers/recovery-fixture.ts"
import { recoveryCompletePayload } from "../helpers/recovery-harness-payloads.ts"
import { RP_ID } from "../helpers/wallet-init-registration-fixture.ts"
import { createTestAuthenticator } from "../helpers/webauthn-fixture.ts"
import {
  createMigratedTestDatabase,
  type MigratedTestDatabase,
} from "../schema/postgres-test-harness.ts"

let fixture: MigratedTestDatabase | undefined
let database: Kysely<Database>

type RecoveryLifecycleFixture = {
  readonly token: string
  readonly otherToken: string
  readonly walletId: WalletId
}

beforeAll(async () => {
  fixture = await createMigratedTestDatabase()
  database = fixture.database
  await initializeRecoveryDatabase(database)
})

afterAll(async () => {
  await fixture?.cleanup()
})

describe("recovery canonical AAD postgres", () => {
  it("Given a canonical recovery wrapping When stored through HTTP Then PostgreSQL durably stores exactly one row", async () => {
    const fixture = await createPostgresRecoveryFixture(database)
    const before = await recoveryState(database, fixture.walletId)
    try {
      const response = await postWrapping(fixture, recoveryWrappingPayload(fixture.walletId))
      const after = await recoveryState(database, fixture.walletId)

      expect(response.statusCode).toBe(200)
      expect(response.json()).toMatchObject({ stored: true })
      expect(after).toEqual({ ...before, recoveryRows: 1 })
    } finally {
      await fixture.app.close()
    }
  })

  it.each([
    [
      "inactive wallet",
      async (fixture: RecoveryLifecycleFixture) => {
        await database
          .updateTable("wallets")
          .set({
            status: "revoked",
            encrypted_blob: null,
            encrypted_blob_nonce: null,
            encrypted_blob_aad_hash: null,
            blob_version: null,
            aead_alg: null,
            dek_id: null,
          })
          .where("id", "=", fixture.walletId)
          .execute()
        return recoveryWrappingPayload(fixture.walletId)
      },
      (fixture: RecoveryLifecycleFixture) => fixture.token,
    ],
    [
      "noncurrent DEK",
      async (fixture: RecoveryLifecycleFixture) => {
        await database
          .updateTable("wallets")
          .set({ dek_id: "dek_noncurrent_owner" })
          .where("id", "=", fixture.walletId)
          .execute()
        return recoveryWrappingPayload(fixture.walletId)
      },
      (fixture: RecoveryLifecycleFixture) => fixture.token,
    ],
    [
      "stale wallet version",
      async (fixture: RecoveryLifecycleFixture) =>
        recoveryWrappingPayload(fixture.walletId, { walletVersion: 2 }),
      (fixture: RecoveryLifecycleFixture) => fixture.token,
    ],
    [
      "cross-user token",
      async (fixture: RecoveryLifecycleFixture) =>
        recoveryWrappingPayload(fixture.walletId, { userId: RECOVERY_OTHER_USER_ID }),
      (fixture: RecoveryLifecycleFixture) => fixture.otherToken,
    ],
  ] as const)("Given %s When recovery wrapping is stored through HTTP Then PostgreSQL rejects with no rows", async (_scenario, payloadFor, tokenFor) => {
    const fixture = await createPostgresRecoveryFixture(database)
    const before = await recoveryState(database, fixture.walletId)

    try {
      const response = await postWrapping(
        { ...fixture, token: tokenFor(fixture) },
        await payloadFor(fixture),
      )
      const after = await recoveryState(database, fixture.walletId)

      expect(response.statusCode).toBe(409)
      expect(response.json()).toMatchObject({ error: { code: "recovery_conflict" } })
      expect(after).toEqual(before)
    } finally {
      await fixture.app.close()
    }
  })

  it.each([
    ["kdfInfo", { kdfInfo: "wallet-recovery:v1:tampered" }],
    ["kdfSalt", { kdfSalt: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE" }],
    ["wrappedDEKAad", { wrappedDEKAad: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI" }],
  ] as const)("Given a recovery wrapping with tampered %s When stored through HTTP Then PostgreSQL state is unchanged", async (_field, mutation) => {
    const fixture = await createPostgresRecoveryFixture(database)
    const before = await recoveryState(database, fixture.walletId)

    try {
      const response = await postWrapping(fixture, {
        ...recoveryWrappingPayload(fixture.walletId),
        ...mutation,
      })
      const after = await recoveryState(database, fixture.walletId)

      expect({
        statusCode: response.statusCode,
        body: response.json(),
        stateChanged: after.recoveryRows !== before.recoveryRows,
        before,
        after,
      }).toEqual({
        statusCode: 400,
        body: { error: { code: "invalid_aad_hash", message: "invalid_aad_hash" } },
        stateChanged: false,
        before,
        after: before,
      })
    } finally {
      await fixture.app.close()
    }
  })

  it("Given caller-selected passkey KDF info with matching AAD When recovery completes Then PostgreSQL state is unchanged", async () => {
    const fixture = await preparedCompletionFixture()
    const request = recoveryCompletePayload(fixture.walletId, fixture)
    const kdfInfo = "wallet-kek:v1:caller-selected"
    const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo)))
    const wrappedDEKAad = encodeBytesToBase64Url(
      createDekWrappingAad({
        purpose: "wallet-dek-wrap",
        rp_id: RP_ID,
        user_id: RECOVERY_USER_ID,
        wallet_id: fixture.walletId,
        credential_id: request.keyWrapping.credentialId,
        prf_input_hash: encodeBytesToBase64Url(
          sha256(Buffer.from(request.keyWrapping.prfInput, "base64url")),
        ),
        wrapping_version: request.keyWrapping.wrappingVersion,
        wrapping_alg: request.keyWrapping.wrappingAlg,
        kdf_alg: request.keyWrapping.kdfAlg,
        kdf_info_hash: kdfInfoHash,
        dek_id: RECOVERY_DEK_ID,
      }).hash,
    )
    const before = await recoveryState(database, fixture.walletId)
    try {
      const response = await postComplete(fixture, {
        ...request,
        keyWrapping: { ...request.keyWrapping, kdfInfo, wrappedDEKAad },
      })
      expect(response.statusCode).toBe(400)
      expect(response.json()).toMatchObject({ error: { code: "invalid_aad_hash" } })
      await expect(recoveryState(database, fixture.walletId)).resolves.toEqual(before)
    } finally {
      await fixture.app.close()
    }
  })

  it.each([
    ["kdfInfo", { kdf_info: "wallet-recovery:v1:tampered" }],
    ["kdfSalt", { kdf_salt: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE" }],
    ["wrappedDEKAad", { wrapped_dek_aad_hash: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI" }],
  ] as const)("Given stored recovery %s is tampered When completion runs Then no PostgreSQL state mutates", async (_field, mutation) => {
    const fixture = await preparedCompletionFixture()
    await database
      .updateTable("wallet_recovery_wrappings")
      .set(mutation)
      .where("wallet_id", "=", fixture.walletId)
      .execute()
    const before = await recoveryState(database, fixture.walletId)
    try {
      const response = await postComplete(
        fixture,
        recoveryCompletePayload(fixture.walletId, fixture),
      )
      expect(response.statusCode).toBe(400)
      expect(response.json()).toMatchObject({ error: { code: "invalid_aad_hash" } })
      await expect(recoveryState(database, fixture.walletId)).resolves.toEqual(before)
    } finally {
      await fixture.app.close()
    }
  })
})

async function preparedCompletionFixture() {
  const fixture = await createPostgresRecoveryFixture(database)
  await postWrapping(fixture, recoveryWrappingPayload(fixture.walletId))
  const options = RecoveryOptionsResponseSchema.parse(
    (
      await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/recovery/options`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload: {},
      })
    ).json(),
  )
  return {
    ...fixture,
    registrationChallenge: options.registrationOptions.challenge,
    newPasskey: createTestAuthenticator(RP_ID),
  }
}

async function postWrapping(
  fixture: { readonly app: FastifyInstance; readonly token: string; readonly walletId: string },
  payload: object,
): Promise<{ readonly statusCode: number; json(): unknown }> {
  return fixture.app.inject({
    method: "POST",
    url: `/v1/wallets/${fixture.walletId}/recovery/wrappings`,
    headers: { authorization: `Bearer ${fixture.token}` },
    payload,
  })
}

async function postComplete(
  fixture: { readonly app: FastifyInstance; readonly token: string; readonly walletId: string },
  payload: object,
): Promise<{ readonly statusCode: number; json(): unknown }> {
  return fixture.app.inject({
    method: "POST",
    url: `/v1/wallets/${fixture.walletId}/recovery/complete`,
    headers: { authorization: `Bearer ${fixture.token}` },
    payload,
  })
}
