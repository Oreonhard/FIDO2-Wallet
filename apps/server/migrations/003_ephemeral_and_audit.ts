import type { Kysely } from "kysely"
import { sql } from "kysely"

export async function up(database: Kysely<unknown>): Promise<void> {
  await database.schema
    .createTable("device_pairing_sessions")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("user_id", "varchar(128)", (column) => column.notNull())
    .addColumn("wallet_id", "varchar(128)", (column) => column.notNull())
    .addColumn("old_device_credential_id", "varchar(128)", (column) => column.notNull())
    .addColumn("new_device_credential_id", "varchar(128)")
    .addColumn("old_device_name", "varchar(128)", (column) => column.notNull())
    .addColumn("new_device_name", "varchar(128)")
    .addColumn("old_device_ephemeral_public_key", "varchar(128)", (column) => column.notNull())
    .addColumn("new_device_ephemeral_public_key", "varchar(128)")
    .addColumn("transcript_hash", "varchar(128)")
    .addColumn("sas_code_hash", "varchar(128)")
    .addColumn("encrypted_dek_for_new_device", "text")
    .addColumn("encrypted_dek_nonce", "varchar(64)")
    .addColumn("encrypted_dek_aad_hash", "varchar(128)")
    .addColumn("encrypted_dek_hash", "varchar(128)")
    .addColumn("status", "varchar(32)", (column) => column.notNull())
    .addColumn("expires_at", "timestamptz", (column) => column.notNull())
    .addColumn("approved_at", "timestamptz")
    .addColumn("completed_at", "timestamptz")
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addForeignKeyConstraint(
      "device_pairing_sessions_wallet_owner_fk",
      ["wallet_id", "user_id"],
      "wallets",
      ["id", "user_id"],
      (constraint) => constraint.onDelete("cascade"),
    )
    .addForeignKeyConstraint(
      "device_pairing_sessions_old_credential_owner_fk",
      ["old_device_credential_id", "user_id"],
      "webauthn_credentials",
      ["id", "user_id"],
    )
    .addForeignKeyConstraint(
      "device_pairing_sessions_new_credential_owner_fk",
      ["new_device_credential_id", "user_id"],
      "webauthn_credentials",
      ["id", "user_id"],
    )
    .addCheckConstraint(
      "device_pairing_sessions_expiry_after_creation",
      sql`expires_at > created_at`,
    )
    .addCheckConstraint(
      "device_pairing_sessions_status_valid",
      sql`status in (
        'created', 'joined', 'approved', 'dek_transferred',
        'completed', 'expired', 'cancelled'
      )`,
    )
    .execute()

  await database.schema
    .createIndex("device_pairing_sessions_wallet_status_idx")
    .on("device_pairing_sessions")
    .columns(["user_id", "wallet_id", "status"])
    .execute()
  await database.schema
    .createIndex("device_pairing_sessions_expires_at_idx")
    .on("device_pairing_sessions")
    .column("expires_at")
    .execute()

  await database.schema
    .createTable("webauthn_challenges")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("user_id", "varchar(128)", (column) =>
      column.notNull().references("users.id").onDelete("cascade"),
    )
    .addColumn("challenge", "varchar(512)", (column) => column.notNull().unique())
    .addColumn("ceremony", "varchar(32)", (column) => column.notNull())
    .addColumn("expires_at", "timestamptz", (column) => column.notNull())
    .addColumn("consumed_at", "timestamptz")
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addCheckConstraint("webauthn_challenges_expiry_after_creation", sql`expires_at > created_at`)
    .addCheckConstraint(
      "webauthn_challenges_short_lived",
      sql`expires_at <= created_at + interval '5 minutes'`,
    )
    .addCheckConstraint(
      "webauthn_challenges_ceremony_valid",
      sql`ceremony in ('registration', 'authentication')`,
    )
    .addCheckConstraint(
      "webauthn_challenges_consumption_valid",
      sql`consumed_at is null or (consumed_at >= created_at and consumed_at < expires_at)`,
    )
    .execute()

  await database.schema
    .createIndex("webauthn_challenges_expires_at_idx")
    .on("webauthn_challenges")
    .column("expires_at")
    .execute()

  await database.schema
    .createTable("audit_events")
    .addColumn("id", "varchar(128)", (column) => column.primaryKey())
    .addColumn("user_id", "varchar(128)", (column) =>
      column.notNull().references("users.id").onDelete("restrict"),
    )
    .addColumn("wallet_id", "varchar(128)")
    .addColumn("event_type", "varchar(128)", (column) => column.notNull())
    .addColumn("event_data", "jsonb", (column) => column.notNull())
    .addColumn("occurred_at", "timestamptz", (column) => column.notNull())
    .addColumn("created_at", "timestamptz", (column) => column.notNull().defaultTo(sql`now()`))
    .addForeignKeyConstraint(
      "audit_events_wallet_owner_fk",
      ["wallet_id", "user_id"],
      "wallets",
      ["id", "user_id"],
      (constraint) => constraint.onDelete("restrict"),
    )
    .execute()

  await database.schema
    .createIndex("audit_events_wallet_time_idx")
    .on("audit_events")
    .columns(["user_id", "wallet_id", "occurred_at"])
    .execute()

  await sql`
    create function reject_audit_event_mutation()
    returns trigger
    language plpgsql
    as $function$
    begin
      raise exception 'audit events are append-only';
    end;
    $function$
  `.execute(database)
  await sql`
    create trigger audit_events_append_only
    before update or delete on audit_events
    for each row execute function reject_audit_event_mutation()
  `.execute(database)
}

export async function down(database: Kysely<unknown>): Promise<void> {
  await database.schema.dropTable("audit_events").execute()
  await sql`drop function reject_audit_event_mutation()`.execute(database)
  await database.schema.dropTable("webauthn_challenges").execute()
  await database.schema.dropTable("device_pairing_sessions").execute()
}
