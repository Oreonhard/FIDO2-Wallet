export type PairingErrorCode =
  | "wallet_not_found"
  | "credential_map_mismatch"
  | "pairing_session_not_found"
  | "pairing_session_expired"
  | "pairing_state_conflict"
  | "pairing_sas_mismatch"
  | "pairing_transcript_mismatch"
  | "pairing_credential_mismatch"
  | "invalid_aad_hash"

export type PairingCryptoErrorCode = "pairing_dek_authentication_failed"

const ERROR_MESSAGES: Record<PairingErrorCode, string> = {
  wallet_not_found: "Wallet was not found",
  credential_map_mismatch: "Credential does not belong to the authenticated wallet owner",
  pairing_session_not_found: "Pairing session was not found",
  pairing_session_expired: "Pairing session expired",
  pairing_state_conflict: "Pairing state transition is invalid",
  pairing_sas_mismatch: "Pairing SAS confirmation failed",
  pairing_transcript_mismatch: "Pairing transcript is stale",
  pairing_credential_mismatch: "Pairing credential binding failed",
  invalid_aad_hash: "AAD hash metadata is invalid",
}

export class PairingError extends Error {
  readonly name = "PairingError"
  readonly code: PairingErrorCode

  constructor(code: PairingErrorCode) {
    super(ERROR_MESSAGES[code])
    this.code = code
  }
}

export class PairingCryptoError extends Error {
  readonly name = "PairingCryptoError"
  readonly code: PairingCryptoErrorCode

  constructor(code: PairingCryptoErrorCode, options?: ErrorOptions) {
    super(PAIRING_CRYPTO_ERROR_MESSAGES[code], options)
    this.code = code
  }
}

const PAIRING_CRYPTO_ERROR_MESSAGES: Record<PairingCryptoErrorCode, string> = {
  pairing_dek_authentication_failed: "Pairing DEK authentication failed",
}
