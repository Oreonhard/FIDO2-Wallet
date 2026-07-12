import type { Kysely, Transaction } from "kysely"
import { sql } from "kysely"
import type {
  RotationCompleteRequest,
  RotationCompleteResponse,
  RotationOptionsResponse,
} from "../../../../packages/protocol/src/future-schemas.ts"
import {
  RotationCompleteResponseSchema,
  RotationOptionsResponseSchema,
} from "../../../../packages/protocol/src/future-schemas.ts"
import type { CredentialId, UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import { DekRotationError } from "./dek-rotation-errors.ts"
import {
  assertUniqueTargets,
  assertWalletAad,
  credentialIds,
  keyWrappingRow,
  recoveryWrappingRow,
} from "./dek-rotation-material.ts"
import { activeCredentialTargets, activeRecoveryTargets } from "./dek-rotation-queries.ts"

export class DekRotationService {
  readonly #database: Kysely<Database>
  readonly #rpConfig: RpConfig

  constructor(options: { readonly database: Kysely<Database>; readonly rpConfig: RpConfig }) {
    this.#database = options.database
    this.#rpConfig = options.rpConfig
  }

  async options(userId: UserId, walletId: WalletId): Promise<RotationOptionsResponse> {
    const material = await this.#database
      .selectFrom("wallets")
      .select([
        "wallet_version",
        "encrypted_blob",
        "encrypted_blob_nonce",
        "encrypted_blob_aad_hash",
        "blob_version",
        "aead_alg",
        "dek_id",
      ])
      .where("id", "=", walletId)
      .where("user_id", "=", userId)
      .where("status", "=", "active")
      .executeTakeFirst()
    if (
      material === undefined ||
      material.encrypted_blob === null ||
      material.encrypted_blob_nonce === null ||
      material.encrypted_blob_aad_hash === null ||
      material.blob_version === null ||
      material.aead_alg === null ||
      material.dek_id === null
    ) {
      throw new DekRotationError("wallet_not_found")
    }
    const activeCredentials = await activeCredentialTargets(this.#database, userId, walletId)
    if (activeCredentials.length === 0) throw new DekRotationError("rotation_conflict")
    return RotationOptionsResponseSchema.parse({
      walletId,
      currentWalletVersion: material.wallet_version,
      currentDekId: material.dek_id,
      walletVersion: material.wallet_version,
      blobVersion: material.blob_version,
      dekId: material.dek_id,
      aeadAlg: material.aead_alg,
      encryptedWalletBlob: material.encrypted_blob,
      encryptedBlobNonce: material.encrypted_blob_nonce,
      encryptedBlobAad: material.encrypted_blob_aad_hash,
      activeCredentials,
      recoveryWrappings: await activeRecoveryTargets(this.#database, userId, walletId),
    })
  }

  complete(
    userId: UserId,
    walletId: WalletId,
    request: RotationCompleteRequest,
  ): Promise<RotationCompleteResponse> {
    return this.#database
      .transaction()
      .execute((transaction) =>
        completeInTransaction(transaction, this.#rpConfig, userId, walletId, request),
      )
  }
}

export function createPostgresDekRotationService(options: {
  readonly database: Kysely<Database>
  readonly rpConfig: RpConfig
}): DekRotationService {
  return new DekRotationService(options)
}

async function completeInTransaction(
  transaction: Transaction<Database>,
  rpConfig: RpConfig,
  userId: UserId,
  walletId: WalletId,
  request: RotationCompleteRequest,
): Promise<RotationCompleteResponse> {
  if (request.walletVersion !== request.expectedWalletVersion + 1) {
    throw new DekRotationError("rotation_conflict")
  }
  assertUniqueTargets(request)
  const wallet = await lockWallet(transaction, userId, walletId)
  if (wallet === undefined) throw new DekRotationError("wallet_not_found")
  if (
    wallet.status !== "active" ||
    wallet.wallet_version !== request.expectedWalletVersion ||
    wallet.dek_id === null ||
    wallet.dek_id === request.dekId
  ) {
    throw new DekRotationError("rotation_conflict")
  }
  const rpId = primaryRpId(rpConfig)
  assertWalletAad({ userId, walletId, request, rpId })
  await assertCredentialsActive(transaction, userId, credentialIds(request))
  const recoveryTargets = await activeRecoveryTargets(transaction, userId, walletId)
  const keyRows = request.activeKeyWrappings.map((wrapping) =>
    keyWrappingRow({ userId, walletId, request, wrapping, rpId }),
  )
  const recoveryRows = request.activeRecoveryWrappings.map((wrapping) =>
    recoveryWrappingRow({
      userId,
      walletId,
      request,
      wrapping,
      current: recoveryTargetFor(recoveryTargets, wrapping.recoveryKeyId),
      rpId,
    }),
  )

  await revokeOldWrappings(transaction, userId, walletId)
  await replaceWalletCiphertext(transaction, userId, walletId, request)
  if (keyRows.length > 0)
    await transaction.insertInto("wallet_key_wrappings").values(keyRows).execute()
  if (recoveryRows.length > 0)
    await transaction.insertInto("wallet_recovery_wrappings").values(recoveryRows).execute()
  return RotationCompleteResponseSchema.parse({
    rotated: true,
    walletId,
    walletVersion: request.walletVersion,
    dekId: request.dekId,
  })
}

function recoveryTargetFor(
  targets: Awaited<ReturnType<typeof activeRecoveryTargets>>,
  recoveryKeyId: RotationCompleteRequest["activeRecoveryWrappings"][number]["recoveryKeyId"],
) {
  const target = targets.find((candidate) => candidate.recoveryKeyId === recoveryKeyId)
  if (target === undefined) throw new DekRotationError("rotation_conflict")
  return target
}

function lockWallet(transaction: Transaction<Database>, userId: UserId, walletId: WalletId) {
  return transaction
    .selectFrom("wallets")
    .select(["wallet_version", "status", "dek_id"])
    .where("id", "=", walletId)
    .where("user_id", "=", userId)
    .forUpdate()
    .executeTakeFirst()
}

async function assertCredentialsActive(
  transaction: Transaction<Database>,
  userId: UserId,
  ids: readonly CredentialId[],
): Promise<void> {
  const rows = await transaction
    .selectFrom("webauthn_credentials")
    .select("id")
    .where("user_id", "=", userId)
    .where("id", "in", [...ids])
    .where("revoked_at", "is", null)
    .execute()
  if (rows.length !== ids.length) throw new DekRotationError("rotation_conflict")
}

async function revokeOldWrappings(
  transaction: Transaction<Database>,
  userId: UserId,
  walletId: WalletId,
): Promise<void> {
  await transaction
    .updateTable("wallet_key_wrappings")
    .set({ active: false, revoked_at: sql`now()` })
    .where("user_id", "=", userId)
    .where("wallet_id", "=", walletId)
    .where("active", "=", true)
    .execute()
  await transaction
    .updateTable("wallet_recovery_wrappings")
    .set({ active: false, revoked_at: sql`now()` })
    .where("user_id", "=", userId)
    .where("wallet_id", "=", walletId)
    .where("active", "=", true)
    .execute()
}

function replaceWalletCiphertext(
  transaction: Transaction<Database>,
  userId: UserId,
  walletId: WalletId,
  request: RotationCompleteRequest,
) {
  return transaction
    .updateTable("wallets")
    .set({
      wallet_version: request.walletVersion,
      encrypted_blob: request.encryptedWalletBlob,
      encrypted_blob_nonce: request.encryptedBlobNonce,
      encrypted_blob_aad_hash: request.encryptedBlobAad,
      blob_version: request.blobVersion,
      aead_alg: request.aeadAlg,
      dek_id: request.dekId,
      updated_at: sql`now()`,
    })
    .where("id", "=", walletId)
    .where("user_id", "=", userId)
    .where("wallet_version", "=", request.expectedWalletVersion)
    .executeTakeFirstOrThrow()
}

function primaryRpId(rpConfig: RpConfig): string {
  const rpId = rpConfig.rpIds[0]
  if (rpId === undefined) throw new DekRotationError("rotation_conflict")
  return rpId
}
