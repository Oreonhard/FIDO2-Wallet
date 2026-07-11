import type { Kysely } from "kysely"
import { sql } from "kysely"

export async function up(database: Kysely<unknown>): Promise<void> {
  await database.schema
    .createTable("wallets")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("user_id", "varchar(128)", (column) =>
      column.notNull().references("users.id").onDelete("cascade"),
    )
    .addColumn("wallet_version", "integer", (column) => column.notNull().defaultTo(1))
    .addColumn("encrypted_blob", "text")
    .addColumn("encrypted_blob_nonce", "varchar(64)")
    .addColumn("encrypted_blob_aad_hash", "varchar(128)")
    .addColumn("blob_version", "integer")
    .addColumn("aead_alg", "varchar(32)")
    .addColumn("dek_id", "varchar(128)")
    .addColumn("status", "varchar(32)", (column) => column.notNull())
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addColumn("updated_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addUniqueConstraint("wallets_id_user_unique", ["id", "user_id"])
    .addCheckConstraint("wallets_wallet_version_positive", sql`wallet_version > 0`)
    .addCheckConstraint(
      "wallets_blob_version_positive",
      sql`blob_version is null or blob_version > 0`,
    )
    .addCheckConstraint(
      "wallets_status_valid",
      sql`status in ('initializing', 'active', 'rotating', 'revoked')`,
    )
    .addCheckConstraint(
      "wallets_ciphertext_complete",
      sql`(
        encrypted_blob is null and encrypted_blob_nonce is null and
        encrypted_blob_aad_hash is null and blob_version is null and
        aead_alg is null and dek_id is null
      ) or (
        encrypted_blob is not null and encrypted_blob_nonce is not null and
        encrypted_blob_aad_hash is not null and blob_version is not null and
        aead_alg = 'AES-GCM-256' and dek_id is not null
      )`,
    )
    .execute()

  await database.schema
    .createIndex("wallets_user_status_idx")
    .on("wallets")
    .columns(["user_id", "status"])
    .execute()

  await database.schema
    .createTable("wallet_key_wrappings")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("user_id", "varchar(128)", (column) => column.notNull())
    .addColumn("wallet_id", "varchar(128)", (column) => column.notNull())
    .addColumn("wallet_version", "integer", (column) => column.notNull())
    .addColumn("credential_id", "varchar(128)", (column) => column.notNull())
    .addColumn("dek_id", "varchar(128)", (column) => column.notNull())
    .addColumn("prf_input", "varchar(128)", (column) => column.notNull())
    .addColumn("prf_input_hash", "varchar(128)", (column) => column.notNull())
    .addColumn("kdf_alg", "varchar(32)", (column) => column.notNull())
    .addColumn("kdf_info", "varchar(512)", (column) => column.notNull())
    .addColumn("kdf_info_hash", "varchar(128)", (column) => column.notNull())
    .addColumn("wrapping_alg", "varchar(32)", (column) => column.notNull())
    .addColumn("wrapping_version", "integer", (column) => column.notNull())
    .addColumn("wrapped_dek", "text", (column) => column.notNull())
    .addColumn("wrapped_dek_nonce", "varchar(64)", (column) => column.notNull())
    .addColumn("wrapped_dek_aad_hash", "varchar(128)", (column) => column.notNull())
    .addColumn("active", "boolean", (column) => column.notNull().defaultTo(true))
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addColumn("revoked_at", "timestamptz")
    .addForeignKeyConstraint(
      "wallet_key_wrappings_wallet_owner_fk",
      ["wallet_id", "user_id"],
      "wallets",
      ["id", "user_id"],
      (constraint) => constraint.onDelete("cascade"),
    )
    .addForeignKeyConstraint(
      "wallet_key_wrappings_credential_owner_fk",
      ["credential_id", "user_id"],
      "webauthn_credentials",
      ["id", "user_id"],
      (constraint) => constraint.onDelete("cascade"),
    )
    .addUniqueConstraint("wallet_key_wrappings_version_unique", [
      "wallet_id",
      "credential_id",
      "dek_id",
      "wrapping_version",
    ])
    .addCheckConstraint("wallet_key_wrappings_wallet_version_positive", sql`wallet_version > 0`)
    .addCheckConstraint("wallet_key_wrappings_wrapping_version_positive", sql`wrapping_version > 0`)
    .addCheckConstraint("wallet_key_wrappings_kdf_valid", sql`kdf_alg = 'HKDF-SHA256'`)
    .addCheckConstraint("wallet_key_wrappings_alg_valid", sql`wrapping_alg = 'AES-GCM-256'`)
    .addCheckConstraint(
      "wallet_key_wrappings_active_consistent",
      sql`(active and revoked_at is null) or (not active and revoked_at is not null)`,
    )
    .execute()

  await sql`
    create unique index wallet_key_wrappings_one_active
    on wallet_key_wrappings (wallet_id, credential_id, dek_id)
    where active
  `.execute(database)

  await database.schema
    .createTable("wallet_recovery_wrappings")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("user_id", "varchar(128)", (column) => column.notNull())
    .addColumn("wallet_id", "varchar(128)", (column) => column.notNull())
    .addColumn("wallet_version", "integer", (column) => column.notNull())
    .addColumn("dek_id", "varchar(128)", (column) => column.notNull())
    .addColumn("recovery_method_type", "varchar(32)", (column) => column.notNull())
    .addColumn("recovery_key_id", "varchar(128)", (column) => column.notNull())
    .addColumn("kdf_alg", "varchar(32)", (column) => column.notNull())
    .addColumn("kdf_salt", "varchar(128)", (column) => column.notNull())
    .addColumn("kdf_info", "varchar(512)", (column) => column.notNull())
    .addColumn("kdf_info_hash", "varchar(128)", (column) => column.notNull())
    .addColumn("wrapping_alg", "varchar(32)", (column) => column.notNull())
    .addColumn("wrapping_version", "integer", (column) => column.notNull())
    .addColumn("wrapped_dek", "text", (column) => column.notNull())
    .addColumn("wrapped_dek_nonce", "varchar(64)", (column) => column.notNull())
    .addColumn("wrapped_dek_aad_hash", "varchar(128)", (column) => column.notNull())
    .addColumn("active", "boolean", (column) => column.notNull().defaultTo(true))
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addColumn("revoked_at", "timestamptz")
    .addForeignKeyConstraint(
      "wallet_recovery_wrappings_wallet_owner_fk",
      ["wallet_id", "user_id"],
      "wallets",
      ["id", "user_id"],
      (constraint) => constraint.onDelete("cascade"),
    )
    .addUniqueConstraint("wallet_recovery_wrappings_version_unique", [
      "wallet_id",
      "recovery_key_id",
      "dek_id",
      "wrapping_version",
    ])
    .addCheckConstraint("wallet_recovery_wallet_version_positive", sql`wallet_version > 0`)
    .addCheckConstraint("wallet_recovery_wrapping_version_positive", sql`wrapping_version > 0`)
    .addCheckConstraint("wallet_recovery_method_valid", sql`recovery_method_type = 'random_code'`)
    .addCheckConstraint("wallet_recovery_kdf_valid", sql`kdf_alg = 'HKDF-SHA256'`)
    .addCheckConstraint("wallet_recovery_alg_valid", sql`wrapping_alg = 'AES-GCM-256'`)
    .addCheckConstraint(
      "wallet_recovery_active_consistent",
      sql`(active and revoked_at is null) or (not active and revoked_at is not null)`,
    )
    .execute()

  await sql`
    create unique index wallet_recovery_wrappings_one_active
    on wallet_recovery_wrappings (wallet_id, recovery_key_id, dek_id)
    where active
  `.execute(database)
}

export async function down(database: Kysely<unknown>): Promise<void> {
  await database.schema.dropTable("wallet_recovery_wrappings").execute()
  await database.schema.dropTable("wallet_key_wrappings").execute()
  await database.schema.dropTable("wallets").execute()
}
