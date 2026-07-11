import type { Kysely } from "kysely"
import {
  CredentialIdSchema,
  DekIdSchema,
  PairingIdSchema,
  UserIdSchema,
  WalletIdSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import { UsersRepository } from "../../src/repositories/users-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"

export const ALICE = UserIdSchema.parse("user_alice")
export const BOB = UserIdSchema.parse("user_bob")
export const WALLET = WalletIdSchema.parse("wallet_primary")
export const SECOND_WALLET = WalletIdSchema.parse("wallet_concurrent")
export const CREDENTIAL = CredentialIdSchema.parse("cred_alice_phone")
export const DEK = DekIdSchema.parse("dek_primary")
export const PAIRING = PairingIdSchema.parse("pair_primary")
export const HASH_32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
export const NONCE_12 = "AAAAAAAAAAAAAAAA"

export async function seedUsers(database: Kysely<Database>): Promise<void> {
  const users = new UsersRepository(database)
  await users.create({ id: ALICE })
  await users.create({ id: BOB })
}

export async function seedWallet(database: Kysely<Database>, walletId = WALLET): Promise<void> {
  const wallets = new WalletsRepository(database)
  await wallets.create({ id: walletId, userId: ALICE, status: "initializing" })
}
