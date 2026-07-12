import type { Kysely, Transaction } from "kysely"
import type { UserId } from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"
import { PostgresWebAuthnChallengesRepository } from "../repositories/postgres-webauthn-challenges-repository.ts"
import type { KeyWrappingWrite } from "../repositories/wallet-key-wrappings-repository.ts"
import { WalletsRepository } from "../repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import { ChallengeService } from "../webauthn/challenge-service.ts"
import { createRpConfig, type RpConfig } from "../webauthn/rp-config.ts"
import { mapPairingSessionRow } from "./postgres-row.ts"
import { PairingService, type PairingStore, type StoredPairingSession } from "./service.ts"

export function createPostgresPairingService(options: {
  readonly database: Kysely<Database>
  readonly clock: Clock
  readonly rpConfig?: RpConfig
}): PairingService {
  const challenges = new ChallengeService({
    repository: new PostgresWebAuthnChallengesRepository(options.database, () =>
      options.clock.nowMs(),
    ),
    clock: options.clock,
  })
  const rpConfig =
    options.rpConfig ??
    createRpConfig({
      rpName: "PRF Wallet",
      rpIds: ["wallet.example.test"],
      origins: ["https://wallet.example.test"],
    })
  return new PairingService({
    store: new PostgresPairingStore(options.database),
    clock: options.clock,
    assertionVerifier: new AssertionVerifier({ challenges, rpConfig }),
    rpConfig,
  })
}

class PostgresPairingStore implements PairingStore {
  readonly #database: Kysely<Database>
  readonly #wallets: WalletsRepository
  readonly #credentials: WebAuthnCredentialsRepository

  constructor(database: Kysely<Database>) {
    this.#database = database
    this.#wallets = new WalletsRepository(database)
    this.#credentials = new WebAuthnCredentialsRepository(database)
  }

  findWallet: PairingStore["findWallet"] = (userId, walletId) =>
    this.#wallets.findById(userId, walletId)

  findCredential: PairingStore["findCredential"] = (userId, credentialId) =>
    this.#credentials.findById(userId, credentialId)

  updateCredentialAfterAssertion: PairingStore["updateCredentialAfterAssertion"] = (input) =>
    this.#credentials.updateSignCount(input)

  async insertSession(session: StoredPairingSession): Promise<boolean> {
    const inserted = await this.#database
      .insertInto("device_pairing_sessions")
      .values({
        id: session.id,
        user_id: session.userId,
        wallet_id: session.walletId,
        old_device_credential_id: session.oldCredentialId,
        new_device_credential_id: null,
        old_device_name: session.d1DeviceName,
        new_device_name: null,
        old_device_ephemeral_public_key: session.d1PublicKey,
        new_device_ephemeral_public_key: null,
        transcript_hash: null,
        sas_code_hash: null,
        encrypted_dek_for_new_device: null,
        encrypted_dek_nonce: null,
        encrypted_dek_aad_hash: null,
        encrypted_dek_hash: null,
        status: "created",
        expires_at: new Date(session.expiresAtMs),
        approved_at: null,
        completed_at: null,
      })
      .onConflict((conflict) => conflict.column("id").doNothing())
      .returning("id")
      .executeTakeFirst()
    return inserted !== undefined
  }

  async findSession(
    userId: UserId,
    pairingId: StoredPairingSession["id"],
  ): Promise<StoredPairingSession | undefined> {
    const row = await this.#database
      .selectFrom("device_pairing_sessions as pairing")
      .innerJoin("wallets as wallet", (join) =>
        join
          .onRef("wallet.id", "=", "pairing.wallet_id")
          .onRef("wallet.user_id", "=", "pairing.user_id"),
      )
      .select([
        "pairing.id",
        "pairing.user_id",
        "pairing.wallet_id",
        "pairing.old_device_credential_id",
        "pairing.new_device_credential_id",
        "pairing.old_device_name",
        "pairing.new_device_name",
        "pairing.old_device_ephemeral_public_key",
        "pairing.new_device_ephemeral_public_key",
        "pairing.transcript_hash",
        "pairing.sas_code_hash",
        "pairing.encrypted_dek_for_new_device",
        "pairing.encrypted_dek_nonce",
        "pairing.encrypted_dek_aad_hash",
        "pairing.encrypted_dek_hash",
        "pairing.status",
        "pairing.expires_at",
        "wallet.wallet_version",
      ])
      .where("pairing.id", "=", pairingId)
      .where("pairing.user_id", "=", userId)
      .executeTakeFirst()
    if (row === undefined) return undefined
    return mapPairingSessionRow(row, userId)
  }

  async saveSession(session: StoredPairingSession): Promise<boolean> {
    switch (session.status) {
      case "created":
        return this.updateCreated(session)
      case "joined":
        return this.updateJoined(session)
      case "approved":
        return this.updateApproved(session)
      case "dek_transferred":
        return this.updateTransferred(session)
      case "completed":
        return this.updateCompletedIn(this.#database, session)
      default:
        return assertNever(session.status)
    }
  }

  completeSession: PairingStore["completeSession"] = (input) =>
    this.#database.transaction().execute(async (transaction) => {
      const updated = await this.updateCompletedIn(transaction, input.session)
      if (!updated) return false
      await insertCompletionKeyWrapping(transaction, input.keyWrapping)
      return true
    })

  private async updateCreated(session: StoredPairingSession): Promise<boolean> {
    const updated = await this.#database
      .updateTable("device_pairing_sessions")
      .set({ status: "created" })
      .where("id", "=", session.id)
      .where("user_id", "=", session.userId)
      .where("status", "=", "created")
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }

  private async updateJoined(session: StoredPairingSession): Promise<boolean> {
    const updated = await this.#database
      .updateTable("device_pairing_sessions")
      .set({
        new_device_name: session.d2DeviceName,
        new_device_ephemeral_public_key: session.d2PublicKey,
        sas_code_hash: session.preRegistrationTranscriptHash,
        status: "joined",
      })
      .where("id", "=", session.id)
      .where("user_id", "=", session.userId)
      .where("status", "=", "created")
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }

  private async updateApproved(session: StoredPairingSession): Promise<boolean> {
    const updated = await this.#database
      .updateTable("device_pairing_sessions")
      .set({ status: "approved", approved_at: new Date() })
      .where("id", "=", session.id)
      .where("user_id", "=", session.userId)
      .where("status", "=", "joined")
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }

  private async updateTransferred(session: StoredPairingSession): Promise<boolean> {
    const updated = await this.#database
      .updateTable("device_pairing_sessions")
      .set({
        new_device_credential_id: session.newCredentialId,
        transcript_hash: session.transferTranscriptHash,
        encrypted_dek_for_new_device: session.encryptedDekPayload,
        encrypted_dek_nonce: session.encryptedDekPayloadNonce,
        encrypted_dek_aad_hash: session.encryptedDekPayloadAad,
        encrypted_dek_hash: session.encryptedDekPayloadHash,
        status: "dek_transferred",
      })
      .where("id", "=", session.id)
      .where("user_id", "=", session.userId)
      .where("status", "=", "approved")
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }

  private async updateCompletedIn(
    database: Kysely<Database> | Transaction<Database>,
    session: StoredPairingSession,
  ): Promise<boolean> {
    const updated = await database
      .updateTable("device_pairing_sessions")
      .set({ status: "completed", completed_at: new Date() })
      .where("id", "=", session.id)
      .where("user_id", "=", session.userId)
      .where("status", "=", "dek_transferred")
      .returning("id")
      .executeTakeFirst()
    return updated !== undefined
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected pairing postgres state: ${JSON.stringify(value)}`)
}

async function insertCompletionKeyWrapping(
  database: Kysely<Database> | Transaction<Database>,
  input: KeyWrappingWrite,
): Promise<void> {
  await database
    .insertInto("wallet_key_wrappings")
    .values({
      id: input.id,
      user_id: input.userId,
      wallet_id: input.walletId,
      wallet_version: input.walletVersion,
      credential_id: input.credentialId,
      dek_id: input.dekId,
      prf_input: input.prfInput,
      prf_input_hash: input.prfInputHash,
      kdf_alg: input.kdfAlg,
      kdf_info: input.kdfInfo,
      kdf_info_hash: input.kdfInfoHash,
      wrapping_alg: input.wrappingAlg,
      wrapping_version: input.wrappingVersion,
      wrapped_dek: input.wrappedDek,
      wrapped_dek_nonce: input.wrappedDekNonce,
      wrapped_dek_aad_hash: input.wrappedDekAadHash,
      active: true,
      revoked_at: null,
    })
    .execute()
}
