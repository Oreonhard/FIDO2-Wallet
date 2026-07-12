export type DekRotationErrorCode = "wallet_not_found" | "rotation_conflict" | "invalid_aad_hash"

export class DekRotationError extends Error {
  readonly name = "DekRotationError"
  readonly code: DekRotationErrorCode

  constructor(code: DekRotationErrorCode) {
    super(code)
    this.code = code
  }
}
