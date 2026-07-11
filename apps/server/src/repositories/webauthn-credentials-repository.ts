import type { Kysely, Transaction } from "kysely"
import {
  type CredentialId,
  CredentialIdSchema,
  type UserId,
  UserIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"

const POSTGRES_UNIQUE_VIOLATION = "23505"

export type SignCountReliability = "unknown" | "reliable" | "unreliable_sync_passkey"

export type StoredWebAuthnCredential = {
  readonly id: CredentialId
  readonly userId: UserId
  readonly webAuthnCredentialId: string
  readonly publicKeyCose: Uint8Array
  readonly signCount: number
  readonly signCountReliability: SignCountReliability
  readonly transports: readonly string[]
  readonly backupEligible: boolean
  readonly backupState: boolean
  readonly clientObservedPrfEnabled: boolean
  readonly prfSelfTestPassed: boolean
  readonly revokedAt: Date | null
}

export class WebAuthnCredentialsRepository {
  readonly #database: Kysely<Database> | Transaction<Database>

  constructor(database: Kysely<Database> | Transaction<Database>) {
    this.#database = database
  }

  async create(input: {
    readonly id: CredentialId
    readonly userId: UserId
    readonly webAuthnCredentialId: string
    readonly publicKeyCose: Uint8Array
    readonly signCount: number
    readonly signCountReliability: SignCountReliability
    readonly transports: readonly string[]
    readonly backupEligible: boolean
    readonly backupState: boolean
    readonly userVerifiedRequired: boolean
    readonly clientObservedPrfEnabled: boolean
    readonly prfSelfTestPassed: boolean
    readonly rpId: string
    readonly originAllowlistVersion: number
    readonly authenticatorAttachment?: string
    readonly aaguid?: string
    readonly platform?: string
    readonly credentialProvider?: string
    readonly deviceName?: string
  }): Promise<boolean> {
    try {
      const inserted = await this.#database
        .insertInto("webauthn_credentials")
        .values({
          id: input.id,
          user_id: input.userId,
          webauthn_credential_id: input.webAuthnCredentialId,
          public_key_cose: input.publicKeyCose,
          public_key_jwk: null,
          sign_count: input.signCount,
          sign_count_reliability: input.signCountReliability,
          transports: JSON.stringify(input.transports),
          authenticator_attachment: input.authenticatorAttachment ?? null,
          aaguid: input.aaguid ?? null,
          backup_eligible: input.backupEligible,
          backup_state: input.backupState,
          user_verified_required: input.userVerifiedRequired,
          prf_enabled_client_observed: input.clientObservedPrfEnabled,
          prf_self_test_passed: input.prfSelfTestPassed,
          rp_id: input.rpId,
          origin_allowlist_version: input.originAllowlistVersion,
          platform: input.platform ?? null,
          credential_provider: input.credentialProvider ?? null,
          device_name: input.deviceName ?? null,
          last_used_at: null,
          revoked_at: null,
          revoke_reason: null,
        })
        .onConflict((conflict) => conflict.column("id").doNothing())
        .returning("id")
        .executeTakeFirst()
      return inserted !== undefined
    } catch (error) {
      if (isPostgresUniqueViolation(error)) return false
      throw error
    }
  }

  async findById(
    userId: UserId,
    credentialId: CredentialId,
  ): Promise<StoredWebAuthnCredential | undefined> {
    const row = await this.#database
      .selectFrom("webauthn_credentials")
      .select([
        "id",
        "user_id",
        "webauthn_credential_id",
        "public_key_cose",
        "sign_count",
        "sign_count_reliability",
        "transports",
        "backup_eligible",
        "backup_state",
        "prf_enabled_client_observed",
        "prf_self_test_passed",
        "revoked_at",
      ])
      .where("id", "=", credentialId)
      .where("user_id", "=", userId)
      .executeTakeFirst()
    if (row === undefined) return undefined
    return {
      id: CredentialIdSchema.parse(row.id),
      userId: UserIdSchema.parse(row.user_id),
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
    }
  }

  async listEligibleForPrfSelfTest(userId: UserId): Promise<readonly StoredWebAuthnCredential[]> {
    const rows = await this.#database
      .selectFrom("webauthn_credentials")
      .select([
        "id",
        "user_id",
        "webauthn_credential_id",
        "public_key_cose",
        "sign_count",
        "sign_count_reliability",
        "transports",
        "backup_eligible",
        "backup_state",
        "prf_enabled_client_observed",
        "prf_self_test_passed",
        "revoked_at",
      ])
      .where("user_id", "=", userId)
      .where("prf_enabled_client_observed", "=", true)
      .where("revoked_at", "is", null)
      .orderBy("id")
      .execute()
    return rows.map((row) => ({
      id: CredentialIdSchema.parse(row.id),
      userId: UserIdSchema.parse(row.user_id),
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
    }))
  }

  async updateSignCount(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: SignCountReliability
    readonly usedAt: Date
  }): Promise<boolean> {
    const updated = await this.#database
      .updateTable("webauthn_credentials")
      .set({
        sign_count: input.nextSignCount,
        sign_count_reliability: input.reliability,
        last_used_at: input.usedAt,
      })
      .where("id", "=", input.credentialId)
      .where("user_id", "=", input.userId)
      .where("sign_count", "=", input.expectedSignCount)
      .where("revoked_at", "is", null)
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }

  async markPrfSelfTestPassed(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
  }): Promise<boolean> {
    const updated = await this.#database
      .updateTable("webauthn_credentials")
      .set({ prf_self_test_passed: true })
      .where("id", "=", input.credentialId)
      .where("user_id", "=", input.userId)
      .where("revoked_at", "is", null)
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }
}

function isPostgresUniqueViolation(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === POSTGRES_UNIQUE_VIOLATION
  )
}
