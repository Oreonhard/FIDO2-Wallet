import type { Transaction } from "kysely"
import type { UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import type { Database } from "../db/schema.ts"

export type WalletVersionOwnership = {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly expectedWalletVersion: number
}

export async function lockOwnedWalletAtVersion(
  transaction: Transaction<Database>,
  ownership: WalletVersionOwnership,
): Promise<boolean> {
  const wallet = await transaction
    .selectFrom("wallets")
    .select("wallet_version")
    .where("id", "=", ownership.walletId)
    .where("user_id", "=", ownership.userId)
    .forUpdate()
    .executeTakeFirst()
  return wallet?.wallet_version === ownership.expectedWalletVersion
}
