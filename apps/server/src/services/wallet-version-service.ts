import type { UserId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import { WalletVersionConflictError } from "../errors/wallet-version-conflict.ts"
import type {
  WalletCiphertextUpdate,
  WalletStatus,
  WalletsRepository,
} from "../repositories/wallets-repository.ts"

export type WalletVersionUpdateInput = {
  readonly operation: "complete" | "rotation"
  readonly userId: UserId
  readonly walletId: WalletId
  readonly expectedWalletVersion: number
  readonly ciphertext: WalletCiphertextUpdate
  readonly status: WalletStatus
}

export type WalletVersionUpdateResult = {
  readonly walletVersion: number
}

export class WalletVersionService {
  readonly #wallets: WalletsRepository

  constructor(wallets: WalletsRepository) {
    this.#wallets = wallets
  }

  async updateCiphertext(input: WalletVersionUpdateInput): Promise<WalletVersionUpdateResult> {
    const result = await this.applyOperation(input)
    switch (result.kind) {
      case "updated":
        return { walletVersion: result.walletVersion }
      case "conflict_or_not_found": {
        const stored = await this.#wallets.findById(input.userId, input.walletId)
        throw new WalletVersionConflictError({
          code: "stale_state",
          operation: input.operation,
          expectedWalletVersion: input.expectedWalletVersion,
          currentWalletVersion: stored?.walletVersion,
        })
      }
      default:
        return assertNever(result)
    }
  }

  private applyOperation(input: WalletVersionUpdateInput) {
    switch (input.operation) {
      case "complete":
        return this.#wallets.completeInitial({ ...input, status: "active" })
      case "rotation":
        return this.#wallets.compareAndSwap(input)
      default:
        return assertNever(input.operation)
    }
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected wallet version state: ${JSON.stringify(value)}`)
}
