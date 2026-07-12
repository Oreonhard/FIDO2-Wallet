import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
} from "../../../../packages/protocol/src/ids.ts"

export const NOW_MS = Date.parse("2030-07-10T00:00:00.000Z")
export const USER = UserIdSchema.parse("user_wave1")
export const WALLET = WalletIdSchema.parse("wallet_wave1")
export const OLD_CREDENTIAL = CredentialIdSchema.parse("cred_wave1_old")
export const NEW_CREDENTIAL = CredentialIdSchema.parse("cred_wave1_new")
export const DEK = DekIdSchema.parse("dek_wave1")
export const HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
export const NONCE = "AAAAAAAAAAAAAAAA"
export const CIPHERTEXT = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
export const D1_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
export const D2_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
export const RP_ID = "wallet.example.test"
export const ORIGIN = "https://wallet.example.test"
