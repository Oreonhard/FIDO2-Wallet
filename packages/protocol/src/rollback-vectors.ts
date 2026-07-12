import { z } from "zod"
import { WrappingVersionSchema } from "./ids.ts"
import { strictObject } from "./schema-primitives.ts"

export const WalletVersionSchema = z.number().int().positive()
export const DekVersionSchema = z.number().int().positive()

export const WalletRollbackVectorSchema = strictObject({
  walletVersion: WalletVersionSchema,
  wrappingVersion: WrappingVersionSchema,
  dekVersion: DekVersionSchema,
  expectedWalletVersion: WalletVersionSchema,
}).readonly()

export type WalletRollbackVector = z.infer<typeof WalletRollbackVectorSchema>

export const WALLET_ROLLBACK_ERROR_CODES = [
  "stale_wallet_version",
  "wallet_version_conflict",
] as const

export type WalletRollbackErrorCode = (typeof WALLET_ROLLBACK_ERROR_CODES)[number]

export class WalletRollbackError extends Error {
  readonly name = "WalletRollbackError"
  readonly code: WalletRollbackErrorCode
  readonly currentWalletVersion: number | undefined
  readonly expectedWalletVersion: number | undefined
  readonly observedWalletVersion: number | undefined

  constructor(
    code: WalletRollbackErrorCode,
    versions: {
      readonly currentWalletVersion?: number
      readonly expectedWalletVersion?: number
      readonly observedWalletVersion?: number
    } = {},
  ) {
    super(code)
    this.code = code
    this.currentWalletVersion = versions.currentWalletVersion
    this.expectedWalletVersion = versions.expectedWalletVersion
    this.observedWalletVersion = versions.observedWalletVersion
  }
}

export function assertWalletVersionNotRolledBack(input: {
  readonly lastSeenWalletVersion: number | undefined
  readonly observedWalletVersion: number
}): void {
  if (
    input.lastSeenWalletVersion !== undefined &&
    input.observedWalletVersion < input.lastSeenWalletVersion
  ) {
    throw new WalletRollbackError("stale_wallet_version", {
      currentWalletVersion: input.lastSeenWalletVersion,
      observedWalletVersion: input.observedWalletVersion,
    })
  }
}

export function assertExpectedWalletVersion(input: {
  readonly expectedWalletVersion: number
  readonly currentWalletVersion: number
}): void {
  if (input.expectedWalletVersion !== input.currentWalletVersion) {
    throw new WalletRollbackError("wallet_version_conflict", input)
  }
}
