import {
  CredentialIdSchema,
  PairingIdSchema,
  type UserId,
  WalletIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  AesGcmNonceBase64UrlSchema,
  PairingEncryptedDekPayloadSchema,
  Sha256Base64UrlSchema,
  X25519PublicKeySchema,
} from "../../../../packages/protocol/src/schema-primitives.ts"
import type { DevicePairingSessionTable } from "../db/schema.ts"
import type { PairingStatus, StoredPairingSession } from "./service.ts"

type PairingSessionJoinRow = {
  readonly id: string
  readonly user_id: string
  readonly wallet_id: string
  readonly old_device_credential_id: string
  readonly new_device_credential_id: string | null
  readonly old_device_name: string
  readonly new_device_name: string | null
  readonly old_device_ephemeral_public_key: string
  readonly new_device_ephemeral_public_key: string | null
  readonly transcript_hash: string | null
  readonly sas_code_hash: string | null
  readonly encrypted_dek_for_new_device: string | null
  readonly encrypted_dek_nonce: string | null
  readonly encrypted_dek_aad_hash: string | null
  readonly encrypted_dek_hash: string | null
  readonly status: DevicePairingSessionTable["status"]
  readonly expires_at: Date
  readonly wallet_version: number
}

export function mapPairingSessionRow(
  row: PairingSessionJoinRow,
  userId: UserId,
): StoredPairingSession | undefined {
  const status = activeStatus(row.status)
  if (status === undefined) return undefined
  return {
    id: PairingIdSchema.parse(row.id),
    userId,
    walletId: WalletIdSchema.parse(row.wallet_id),
    walletVersion: row.wallet_version,
    d1DeviceName: row.old_device_name,
    d2DeviceName: row.new_device_name,
    oldCredentialId: CredentialIdSchema.parse(row.old_device_credential_id),
    newCredentialId:
      row.new_device_credential_id === null
        ? null
        : CredentialIdSchema.parse(row.new_device_credential_id),
    d1PublicKey: X25519PublicKeySchema.parse(row.old_device_ephemeral_public_key),
    d2PublicKey:
      row.new_device_ephemeral_public_key === null
        ? null
        : X25519PublicKeySchema.parse(row.new_device_ephemeral_public_key),
    preRegistrationTranscriptHash:
      row.sas_code_hash === null ? null : Sha256Base64UrlSchema.parse(row.sas_code_hash),
    transferTranscriptHash:
      row.transcript_hash === null ? null : Sha256Base64UrlSchema.parse(row.transcript_hash),
    encryptedDekPayload:
      row.encrypted_dek_for_new_device === null
        ? null
        : PairingEncryptedDekPayloadSchema.parse(row.encrypted_dek_for_new_device),
    encryptedDekPayloadNonce:
      row.encrypted_dek_nonce === null
        ? null
        : AesGcmNonceBase64UrlSchema.parse(row.encrypted_dek_nonce),
    encryptedDekPayloadAad:
      row.encrypted_dek_aad_hash === null
        ? null
        : Sha256Base64UrlSchema.parse(row.encrypted_dek_aad_hash),
    encryptedDekPayloadHash:
      row.encrypted_dek_hash === null ? null : Sha256Base64UrlSchema.parse(row.encrypted_dek_hash),
    status,
    expiresAtMs: row.expires_at.getTime(),
  }
}

function activeStatus(status: DevicePairingSessionTable["status"]): PairingStatus | undefined {
  switch (status) {
    case "created":
    case "joined":
    case "approved":
    case "dek_transferred":
    case "completed":
      return status
    case "expired":
    case "cancelled":
      return undefined
    default:
      return assertNever(status)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected pairing postgres row state: ${JSON.stringify(value)}`)
}
