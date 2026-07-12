export type RecoveryErrorCode = "wallet_not_found" | "recovery_conflict" | "invalid_aad_hash"

export class RecoveryError extends Error {
  readonly name = "RecoveryError"
  readonly code: RecoveryErrorCode

  constructor(code: RecoveryErrorCode) {
    super(code)
    this.code = code
  }
}
