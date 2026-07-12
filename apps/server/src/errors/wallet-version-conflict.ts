export const WALLET_VERSION_CONFLICT_CODES = ["stale_state"] as const

export type WalletVersionConflictCode = (typeof WALLET_VERSION_CONFLICT_CODES)[number]

export class WalletVersionConflictError extends Error {
  readonly name = "WalletVersionConflictError"
  readonly code: WalletVersionConflictCode
  readonly operation: string
  readonly expectedWalletVersion: number
  readonly currentWalletVersion: number | undefined

  constructor(input: {
    readonly code: WalletVersionConflictCode
    readonly operation: string
    readonly expectedWalletVersion: number
    readonly currentWalletVersion: number | undefined
  }) {
    super(input.code)
    this.code = input.code
    this.operation = input.operation
    this.expectedWalletVersion = input.expectedWalletVersion
    this.currentWalletVersion = input.currentWalletVersion
  }
}
