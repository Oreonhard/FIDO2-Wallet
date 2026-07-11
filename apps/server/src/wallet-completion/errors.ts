export type WalletCompletionErrorCode =
  | "wallet_not_found"
  | "wallet_already_completed"
  | "no_eligible_credentials"
  | "credential_map_mismatch"
  | "prf_self_test_required"
  | "invalid_aad_hash"
  | "stale_wallet_version"
  | "wallet_completion_conflict"

export class WalletCompletionError extends Error {
  readonly name = "WalletCompletionError"
  readonly code: WalletCompletionErrorCode

  constructor(code: WalletCompletionErrorCode) {
    super(messageForWalletCompletionError(code))
    this.code = code
  }
}

function messageForWalletCompletionError(code: WalletCompletionErrorCode): string {
  switch (code) {
    case "wallet_not_found":
      return "Wallet was not found"
    case "wallet_already_completed":
      return "Wallet is already completed"
    case "no_eligible_credentials":
      return "No eligible credential exists for PRF self-test"
    case "credential_map_mismatch":
      return "Credential does not match PRF options"
    case "prf_self_test_required":
      return "PRF self-test is required before wallet completion"
    case "invalid_aad_hash":
      return "AAD hash metadata is invalid"
    case "stale_wallet_version":
      return "Wallet version is stale"
    case "wallet_completion_conflict":
      return "Wallet completion conflict"
    default:
      return assertNever(code)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected wallet completion error: ${JSON.stringify(value)}`)
}
