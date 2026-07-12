import type { ColumnType, JSONColumnType } from "kysely"

type GeneratedTimestamp = ColumnType<Date, Date | string | undefined, Date | string>
type RequiredTimestamp = ColumnType<Date, Date | string, Date | string>
type NullableTimestamp = ColumnType<
  Date | null,
  Date | string | null | undefined,
  Date | string | null
>
type Binary = ColumnType<Uint8Array, Uint8Array, Uint8Array>

export type UserTable = {
  readonly id: string
  readonly created_at: GeneratedTimestamp
  readonly updated_at: GeneratedTimestamp
}

export type AuthSessionTable = {
  readonly id: string
  readonly user_id: string
  readonly token_hash: Binary
  readonly expires_at: RequiredTimestamp
  readonly revoked_at: NullableTimestamp
  readonly created_at: GeneratedTimestamp
}

export type WebAuthnCredentialTable = {
  readonly id: string
  readonly user_id: string
  readonly webauthn_credential_id: string
  readonly public_key_cose: Binary
  readonly public_key_jwk: ColumnType<
    Readonly<Record<string, string>> | null,
    string | null | undefined,
    string | null
  >
  readonly sign_count: ColumnType<number, number, number>
  readonly sign_count_reliability: "unknown" | "reliable" | "unreliable_sync_passkey"
  readonly transports: JSONColumnType<readonly string[]>
  readonly authenticator_attachment: string | null
  readonly aaguid: string | null
  readonly backup_eligible: boolean
  readonly backup_state: boolean
  readonly user_verified_required: boolean
  readonly prf_enabled_client_observed: boolean
  readonly prf_self_test_passed: boolean
  readonly rp_id: string
  readonly origin_allowlist_version: number
  readonly platform: string | null
  readonly credential_provider: string | null
  readonly device_name: string | null
  readonly created_at: GeneratedTimestamp
  readonly last_used_at: NullableTimestamp
  readonly revoked_at: NullableTimestamp
  readonly revoke_reason: string | null
}

export type WalletTable = {
  readonly id: string
  readonly user_id: string
  readonly wallet_version: number
  readonly encrypted_blob: string | null
  readonly encrypted_blob_nonce: string | null
  readonly encrypted_blob_aad_hash: string | null
  readonly blob_version: number | null
  readonly aead_alg: "AES-GCM-256" | null
  readonly dek_id: string | null
  readonly status: "initializing" | "active" | "rotating" | "revoked"
  readonly created_at: GeneratedTimestamp
  readonly updated_at: GeneratedTimestamp
}

export type WalletKeyWrappingTable = {
  readonly id: string
  readonly user_id: string
  readonly wallet_id: string
  readonly wallet_version: number
  readonly credential_id: string
  readonly dek_id: string
  readonly prf_input: string
  readonly prf_input_hash: string
  readonly kdf_alg: "HKDF-SHA256"
  readonly kdf_info: string
  readonly kdf_info_hash: string
  readonly wrapping_alg: "AES-GCM-256"
  readonly wrapping_version: number
  readonly wrapped_dek: string
  readonly wrapped_dek_nonce: string
  readonly wrapped_dek_aad_hash: string
  readonly active: boolean
  readonly created_at: GeneratedTimestamp
  readonly revoked_at: NullableTimestamp
}

export type WalletRecoveryWrappingTable = {
  readonly id: string
  readonly user_id: string
  readonly wallet_id: string
  readonly wallet_version: number
  readonly dek_id: string
  readonly recovery_method_type: "random_code"
  readonly recovery_key_id: string
  readonly kdf_alg: "HKDF-SHA256"
  readonly kdf_salt: string
  readonly kdf_info: string
  readonly kdf_info_hash: string
  readonly wrapping_alg: "AES-GCM-256"
  readonly wrapping_version: number
  readonly wrapped_dek: string
  readonly wrapped_dek_nonce: string
  readonly wrapped_dek_aad_hash: string
  readonly active: boolean
  readonly created_at: GeneratedTimestamp
  readonly revoked_at: NullableTimestamp
}

export type DevicePairingSessionTable = {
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
  readonly status:
    | "created"
    | "joined"
    | "approved"
    | "dek_transferred"
    | "completed"
    | "expired"
    | "cancelled"
  readonly expires_at: RequiredTimestamp
  readonly approved_at: NullableTimestamp
  readonly completed_at: NullableTimestamp
  readonly created_at: GeneratedTimestamp
}

export type WebAuthnChallengeTable = {
  readonly id: string
  readonly user_id: string
  readonly challenge: string
  readonly ceremony: "registration" | "authentication"
  readonly expires_at: RequiredTimestamp
  readonly consumed_at: NullableTimestamp
  readonly created_at: GeneratedTimestamp
}

export type AuditEventTable = {
  readonly id: string
  readonly user_id: string
  readonly wallet_id: string | null
  readonly event_type: string
  readonly event_data: JSONColumnType<Readonly<Record<string, unknown>>>
  readonly occurred_at: RequiredTimestamp
  readonly created_at: GeneratedTimestamp
}

export type Database = {
  readonly users: UserTable
  readonly auth_sessions: AuthSessionTable
  readonly webauthn_credentials: WebAuthnCredentialTable
  readonly wallets: WalletTable
  readonly wallet_key_wrappings: WalletKeyWrappingTable
  readonly wallet_recovery_wrappings: WalletRecoveryWrappingTable
  readonly device_pairing_sessions: DevicePairingSessionTable
  readonly webauthn_challenges: WebAuthnChallengeTable
  readonly audit_events: AuditEventTable
}
