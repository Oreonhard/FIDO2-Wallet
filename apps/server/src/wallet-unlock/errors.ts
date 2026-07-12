export type WalletUnlockErrorCode =
  | "wallet_not_found"
  | "no_eligible_credentials"
  | "credential_revoked"
  | "credential_map_mismatch"
  | "wallet_unlock_conflict"

export class WalletUnlockError extends Error {
  readonly name = "WalletUnlockError"
  readonly code: WalletUnlockErrorCode

  constructor(code: WalletUnlockErrorCode) {
    super(messageForWalletUnlockError(code))
    this.code = code
  }
}

function messageForWalletUnlockError(code: WalletUnlockErrorCode): string {
  switch (code) {
    case "wallet_not_found":
      return "Wallet was not found"
    case "no_eligible_credentials":
      return "No eligible credential exists for wallet unlock"
    case "credential_revoked":
      return "Credential was revoked"
    case "credential_map_mismatch":
      return "Credential does not match unlock options"
    case "wallet_unlock_conflict":
      return "Wallet unlock conflict"
    default:
      return assertNever(code)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected wallet unlock error: ${JSON.stringify(value)}`)
}
