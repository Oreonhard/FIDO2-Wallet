import { z } from "zod"
import { PROTOCOL_STRING_LIMITS } from "./protocol-limits.ts"

function boundedIdSchema(pattern: RegExp) {
  return z.string().max(PROTOCOL_STRING_LIMITS.id).pipe(z.string().regex(pattern))
}

export const UserIdSchema = boundedIdSchema(/^user_[A-Za-z0-9_-]+$/u).brand("UserId")
export const WalletIdSchema = boundedIdSchema(/^wallet_[A-Za-z0-9_-]+$/u).brand("WalletId")
export const CredentialIdSchema = boundedIdSchema(/^cred_[A-Za-z0-9_-]+$/u).brand("CredentialId")
export const DekIdSchema = boundedIdSchema(/^dek_[A-Za-z0-9_-]+$/u).brand("DekId")
export const PairingIdSchema = boundedIdSchema(/^pair_[A-Za-z0-9_-]+$/u).brand("PairingId")
export const ChallengeIdSchema = boundedIdSchema(/^challenge_[A-Za-z0-9_-]+$/u).brand("ChallengeId")
export const RecoveryKeyIdSchema = boundedIdSchema(/^recovery_[A-Za-z0-9_-]+$/u)
export const WrappingVersionSchema = z.number().int().positive().brand("WrappingVersion")

export type UserId = z.infer<typeof UserIdSchema>
export type WalletId = z.infer<typeof WalletIdSchema>
export type CredentialId = z.infer<typeof CredentialIdSchema>
export type DekId = z.infer<typeof DekIdSchema>
export type PairingId = z.infer<typeof PairingIdSchema>
export type ChallengeId = z.infer<typeof ChallengeIdSchema>
export type WrappingVersion = z.infer<typeof WrappingVersionSchema>
