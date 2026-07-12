import type { Kysely, Transaction } from "kysely"
import {
  CredentialIdSchema,
  DekIdSchema,
  type UserId,
  type WalletId,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"
import {
  type SignCountReliability,
  WebAuthnCredentialsRepository,
} from "../repositories/webauthn-credentials-repository.ts"
import type { WalletUnlockMaterial, WalletUnlockStore } from "./repositories.ts"

export class PostgresWalletUnlockStore implements WalletUnlockStore {
  readonly #database: Kysely<Database> | Transaction<Database>
  readonly #credentials: WebAuthnCredentialsRepository

  constructor(database: Kysely<Database> | Transaction<Database>) {
    this.#database = database
    this.#credentials = new WebAuthnCredentialsRepository(database)
  }

  listEligibleMaterials(
    userId: UserId,
    walletId: WalletId,
  ): Promise<readonly WalletUnlockMaterial[] | undefined> {
    return findActiveUnlockMaterials(this.#database, userId, walletId)
  }

  async findMaterialForCredential(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly credentialId: Parameters<
      WalletUnlockStore["findMaterialForCredential"]
    >[0]["credentialId"]
  }): Promise<WalletUnlockMaterial | undefined> {
    const materials = await this.listEligibleMaterials(input.userId, input.walletId)
    return materials?.find((material) => material.credential.id === input.credentialId)
  }

  async hasRevokedCredentialForWallet(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly credentialId: Parameters<
      WalletUnlockStore["hasRevokedCredentialForWallet"]
    >[0]["credentialId"]
  }): Promise<boolean> {
    const row = await this.#database
      .selectFrom("wallet_key_wrappings as wrapping")
      .innerJoin("webauthn_credentials as credential", (join) =>
        join
          .onRef("credential.id", "=", "wrapping.credential_id")
          .onRef("credential.user_id", "=", "wrapping.user_id"),
      )
      .innerJoin("wallets as wallet", (join) =>
        join
          .onRef("wallet.id", "=", "wrapping.wallet_id")
          .onRef("wallet.user_id", "=", "wrapping.user_id"),
      )
      .select("credential.id")
      .where("wrapping.user_id", "=", input.userId)
      .where("wrapping.wallet_id", "=", input.walletId)
      .where("wrapping.credential_id", "=", input.credentialId)
      .where("wallet.status", "=", "active")
      .where("credential.revoked_at", "is not", null)
      .executeTakeFirst()
    return row !== undefined
  }

  updateCredentialAfterUnlock(input: {
    readonly userId: UserId
    readonly credentialId: Parameters<
      WalletUnlockStore["updateCredentialAfterUnlock"]
    >[0]["credentialId"]
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: SignCountReliability
    readonly usedAt: Date
  }): Promise<boolean> {
    return this.#credentials.updateSignCount(input)
  }
}

async function findActiveUnlockMaterials(
  database: Kysely<Database> | Transaction<Database>,
  userId: UserId,
  walletId: WalletId,
): Promise<readonly WalletUnlockMaterial[] | undefined> {
  const wallet = await database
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
    .where("user_id", "=", userId)
    .where("id", "=", walletId)
    .where("status", "=", "active")
    .executeTakeFirst()
  if (wallet === undefined) return undefined
  if (
    wallet.encrypted_blob === null ||
    wallet.encrypted_blob_nonce === null ||
    wallet.encrypted_blob_aad_hash === null ||
    wallet.blob_version === null ||
    wallet.aead_alg === null ||
    wallet.dek_id === null
  ) {
    return []
  }
  const ciphertext = {
    encryptedWalletBlob: wallet.encrypted_blob,
    encryptedBlobNonce: wallet.encrypted_blob_nonce,
    encryptedBlobAad: wallet.encrypted_blob_aad_hash,
    blobVersion: wallet.blob_version,
    aeadAlg: wallet.aead_alg,
    dekId: DekIdSchema.parse(wallet.dek_id),
  }
  const rows = await database
    .selectFrom("wallet_key_wrappings as wrapping")
    .innerJoin("webauthn_credentials as credential", (join) =>
      join
        .onRef("credential.id", "=", "wrapping.credential_id")
        .onRef("credential.user_id", "=", "wrapping.user_id"),
    )
    .select([
      "wrapping.credential_id",
      "wrapping.prf_input",
      "wrapping.kdf_alg",
      "wrapping.kdf_info",
      "wrapping.wrapping_alg",
      "wrapping.wrapping_version",
      "wrapping.wrapped_dek",
      "wrapping.wrapped_dek_nonce",
      "wrapping.wrapped_dek_aad_hash",
      "credential.webauthn_credential_id",
      "credential.public_key_cose",
      "credential.sign_count",
      "credential.sign_count_reliability",
      "credential.transports",
      "credential.backup_eligible",
      "credential.backup_state",
      "credential.prf_enabled_client_observed",
      "credential.prf_self_test_passed",
      "credential.revoked_at",
    ])
    .where("wrapping.user_id", "=", userId)
    .where("wrapping.wallet_id", "=", walletId)
    .where("wrapping.wallet_version", "=", wallet.wallet_version)
    .where("wrapping.active", "=", true)
    .where("wrapping.revoked_at", "is", null)
    .where("credential.revoked_at", "is", null)
    .where("credential.prf_enabled_client_observed", "=", true)
    .where("credential.prf_self_test_passed", "=", true)
    .orderBy("wrapping.credential_id")
    .execute()
  return rows.map((row) => ({
    walletId,
    walletVersion: wallet.wallet_version,
    ciphertext,
    credential: {
      id: CredentialIdSchema.parse(row.credential_id),
      userId,
      webAuthnCredentialId: row.webauthn_credential_id,
      publicKeyCose: row.public_key_cose,
      signCount: Number(row.sign_count),
      signCountReliability: row.sign_count_reliability,
      transports: row.transports,
      backupEligible: row.backup_eligible,
      backupState: row.backup_state,
      clientObservedPrfEnabled: row.prf_enabled_client_observed,
      prfSelfTestPassed: row.prf_self_test_passed,
      revokedAt: row.revoked_at,
    },
    keyWrapping: {
      credentialId: CredentialIdSchema.parse(row.credential_id),
      prfInput: row.prf_input,
      kdfAlg: row.kdf_alg,
      kdfInfo: row.kdf_info,
      wrappingAlg: row.wrapping_alg,
      wrappingVersion: WrappingVersionSchema.parse(row.wrapping_version),
      wrappedDEK: row.wrapped_dek,
      wrappedDEKNonce: row.wrapped_dek_nonce,
      wrappedDEKAad: row.wrapped_dek_aad_hash,
    },
  }))
}
