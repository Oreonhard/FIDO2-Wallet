import type { Kysely } from "kysely"
import {
  type CredentialId,
  CredentialIdSchema,
  type PairingId,
  PairingIdSchema,
  type UserId,
  type WalletId,
  WalletIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"

export type PairingStatus =
  | "created"
  | "joined"
  | "approved"
  | "dek_transferred"
  | "completed"
  | "expired"
  | "cancelled"

export type StoredDevicePairingSession = {
  readonly id: PairingId
  readonly userId: UserId
  readonly walletId: WalletId
  readonly oldDeviceCredentialId: CredentialId
  readonly newDeviceCredentialId: CredentialId | null
  readonly oldDeviceName: string
  readonly newDeviceName: string | null
  readonly oldDeviceEphemeralPublicKey: string
  readonly newDeviceEphemeralPublicKey: string | null
  readonly transcriptHash: string | null
  readonly sasCodeHash: string | null
  readonly encryptedDekForNewDevice: string | null
  readonly encryptedDekNonce: string | null
  readonly encryptedDekAadHash: string | null
  readonly encryptedDekHash: string | null
  readonly status: PairingStatus
  readonly expiresAt: Date
}

export class DevicePairingSessionsRepository {
  readonly #database: Kysely<Database>

  constructor(database: Kysely<Database>) {
    this.#database = database
  }

  async create(input: {
    readonly id: PairingId
    readonly userId: UserId
    readonly walletId: WalletId
    readonly oldDeviceCredentialId: CredentialId
    readonly oldDeviceName: string
    readonly oldDeviceEphemeralPublicKey: string
    readonly expiresAt: Date
    readonly createdAt: Date
  }): Promise<boolean> {
    const owner = await this.#database
      .selectFrom("wallets")
      .innerJoin("webauthn_credentials", (join) =>
        join
          .onRef("webauthn_credentials.user_id", "=", "wallets.user_id")
          .on("webauthn_credentials.id", "=", input.oldDeviceCredentialId),
      )
      .select("wallets.id")
      .where("wallets.id", "=", input.walletId)
      .where("wallets.user_id", "=", input.userId)
      .executeTakeFirst()
    if (owner === undefined) return false
    await this.#database
      .insertInto("device_pairing_sessions")
      .values({
        id: input.id,
        user_id: input.userId,
        wallet_id: input.walletId,
        old_device_credential_id: input.oldDeviceCredentialId,
        new_device_credential_id: null,
        old_device_name: input.oldDeviceName,
        new_device_name: null,
        old_device_ephemeral_public_key: input.oldDeviceEphemeralPublicKey,
        new_device_ephemeral_public_key: null,
        transcript_hash: null,
        sas_code_hash: null,
        encrypted_dek_for_new_device: null,
        encrypted_dek_nonce: null,
        encrypted_dek_aad_hash: null,
        encrypted_dek_hash: null,
        status: "created",
        expires_at: input.expiresAt,
        approved_at: null,
        completed_at: null,
        created_at: input.createdAt,
      })
      .execute()
    return true
  }

  async findById(
    userId: UserId,
    walletId: WalletId,
    pairingId: PairingId,
  ): Promise<StoredDevicePairingSession | undefined> {
    const row = await this.#database
      .selectFrom("device_pairing_sessions")
      .selectAll()
      .where("id", "=", pairingId)
      .where("user_id", "=", userId)
      .where("wallet_id", "=", walletId)
      .executeTakeFirst()
    if (row === undefined) return undefined
    return {
      id: PairingIdSchema.parse(row.id),
      userId,
      walletId: WalletIdSchema.parse(row.wallet_id),
      oldDeviceCredentialId: CredentialIdSchema.parse(row.old_device_credential_id),
      newDeviceCredentialId:
        row.new_device_credential_id === null
          ? null
          : CredentialIdSchema.parse(row.new_device_credential_id),
      oldDeviceName: row.old_device_name,
      newDeviceName: row.new_device_name,
      oldDeviceEphemeralPublicKey: row.old_device_ephemeral_public_key,
      newDeviceEphemeralPublicKey: row.new_device_ephemeral_public_key,
      transcriptHash: row.transcript_hash,
      sasCodeHash: row.sas_code_hash,
      encryptedDekForNewDevice: row.encrypted_dek_for_new_device,
      encryptedDekNonce: row.encrypted_dek_nonce,
      encryptedDekAadHash: row.encrypted_dek_aad_hash,
      encryptedDekHash: row.encrypted_dek_hash,
      status: row.status,
      expiresAt: row.expires_at,
    }
  }

  async compareAndSwapStatus(input: {
    readonly userId: UserId
    readonly walletId: WalletId
    readonly pairingId: PairingId
    readonly expectedStatus: PairingStatus
    readonly nextStatus: PairingStatus
  }): Promise<boolean> {
    const updated = await this.#database
      .updateTable("device_pairing_sessions")
      .set({ status: input.nextStatus })
      .where("id", "=", input.pairingId)
      .where("user_id", "=", input.userId)
      .where("wallet_id", "=", input.walletId)
      .where("status", "=", input.expectedStatus)
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }
}
