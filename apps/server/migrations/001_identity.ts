import type { Kysely } from "kysely"
import { sql } from "kysely"

export async function up(database: Kysely<unknown>): Promise<void> {
  await database.schema
    .createTable("users")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addColumn("updated_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .execute()

  await database.schema
    .createTable("auth_sessions")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("user_id", "varchar(128)", (column) =>
      column.notNull().references("users.id").onDelete("cascade"),
    )
    .addColumn("token_hash", "bytea", (column) => column.notNull())
    .addColumn("expires_at", "timestamptz", (column) => column.notNull())
    .addColumn("revoked_at", "timestamptz")
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addCheckConstraint("auth_sessions_expiry_after_creation", sql`expires_at > created_at`)
    .execute()

  await database.schema
    .createIndex("auth_sessions_token_hash_unique")
    .unique()
    .on("auth_sessions")
    .column("token_hash")
    .execute()
  await database.schema
    .createIndex("auth_sessions_expires_at_idx")
    .on("auth_sessions")
    .column("expires_at")
    .execute()

  await database.schema
    .createTable("webauthn_credentials")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("user_id", "varchar(128)", (column) =>
      column.notNull().references("users.id").onDelete("cascade"),
    )
    .addColumn("webauthn_credential_id", "varchar(16384)", (column) => column.notNull().unique())
    .addColumn("public_key_cose", "bytea", (column) => column.notNull())
    .addColumn("public_key_jwk", "jsonb")
    .addColumn("sign_count", "bigint", (column) => column.notNull().defaultTo(0))
    .addColumn("sign_count_reliability", "varchar(32)", (column) =>
      column.notNull().defaultTo("unknown"),
    )
    .addColumn("transports", "jsonb", (column) => column.notNull().defaultTo(sql`'[]'::jsonb`))
    .addColumn("authenticator_attachment", "varchar(32)")
    .addColumn("aaguid", "varchar(64)")
    .addColumn("backup_eligible", "boolean", (column) => column.notNull())
    .addColumn("backup_state", "boolean", (column) => column.notNull())
    .addColumn("user_verified_required", "boolean", (column) => column.notNull().defaultTo(true))
    .addColumn("prf_enabled_client_observed", "boolean", (column) =>
      column.notNull().defaultTo(false),
    )
    .addColumn("prf_self_test_passed", "boolean", (column) => column.notNull().defaultTo(false))
    .addColumn("rp_id", "varchar(253)", (column) => column.notNull())
    .addColumn("origin_allowlist_version", "integer", (column) => column.notNull())
    .addColumn("platform", "varchar(64)")
    .addColumn("credential_provider", "varchar(128)")
    .addColumn("device_name", "varchar(128)")
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addColumn("last_used_at", "timestamptz")
    .addColumn("revoked_at", "timestamptz")
    .addColumn("revoke_reason", "varchar(64)")
    .addUniqueConstraint("webauthn_credentials_id_user_unique", ["id", "user_id"])
    .addCheckConstraint(
      "webauthn_credentials_sign_count_range",
      sql`sign_count >= 0 and sign_count <= 4294967295`,
    )
    .addCheckConstraint(
      "webauthn_credentials_sign_count_reliability_valid",
      sql`sign_count_reliability in ('unknown', 'reliable', 'unreliable_sync_passkey')`,
    )
    .execute()

  await database.schema
    .createIndex("webauthn_credentials_user_active_idx")
    .on("webauthn_credentials")
    .columns(["user_id", "revoked_at"])
    .execute()
}

export async function down(database: Kysely<unknown>): Promise<void> {
  await database.schema.dropTable("webauthn_credentials").execute()
  await database.schema.dropTable("auth_sessions").execute()
  await database.schema.dropTable("users").execute()
}
