import { z } from "zod"
import {
  KeyWrappingSchema,
  RecoveryWrappingSchema,
  RecoveryWrappingShape,
  WalletCiphertextSchema,
} from "./crypto-schemas.ts"
import {
  ChallengeIdSchema,
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "./ids.ts"
import {
  BoundedTokenSchema,
  DeviceNameSchema,
  EmptyRequestSchema,
  IsoDateTimeSchema,
  nonemptyReadonlyArray,
  readonlyArray,
  Sha256Base64UrlSchema,
  serverRequest,
  strictObject,
} from "./schema-primitives.ts"
import { WalletRegistrationOptionsSchema } from "./schemas.ts"
import { AssertionResponseSchema, RegistrationResponseSchema } from "./webauthn-schemas.ts"

export const DevSessionsRequestSchema = serverRequest({
  userId: UserIdSchema,
  deviceName: DeviceNameSchema,
})
export const DevSessionsResponseSchema = strictObject({
  accessToken: BoundedTokenSchema,
  tokenType: z.literal("Bearer"),
  userId: UserIdSchema,
  expiresAt: IsoDateTimeSchema,
})

export const RecoveryWrappingsRequestSchema = serverRequest(RecoveryWrappingShape)
export const RecoveryWrappingsResponseSchema = strictObject({
  stored: z.literal(true),
  walletId: WalletIdSchema,
  wrappingVersion: WrappingVersionSchema,
})

export const RecoveryOptionsRequestSchema = EmptyRequestSchema
export const RecoveryOptionsResponseSchema = strictObject({
  walletId: WalletIdSchema,
  ...WalletCiphertextSchema,
  recoveryWrappings: nonemptyReadonlyArray(RecoveryWrappingSchema),
  registrationOptions: WalletRegistrationOptionsSchema,
})

export const RecoveryCompleteRequestSchema = serverRequest({
  expectedWalletVersion: z.number().int().positive(),
  deviceName: DeviceNameSchema,
  registrationResponse: RegistrationResponseSchema,
  clientObservedPrfEnabled: z.boolean(),
  keyWrapping: KeyWrappingSchema,
})
export const RecoveryCompleteResponseSchema = strictObject({
  recovered: z.literal(true),
  walletId: WalletIdSchema,
  credentialId: CredentialIdSchema,
  walletVersion: z.number().int().positive(),
})

export const RevocationLimitationSchema = z.literal(
  "server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients",
)

export const CredentialRevokeRequestSchema = serverRequest({
  reason: z.enum(["user_request", "device_lost", "compromised", "rotation_required"]),
  expectedWalletVersion: z.number().int().positive(),
})
export const CredentialRevokeResponseSchema = strictObject({
  revoked: z.literal(true),
  credentialId: CredentialIdSchema,
  rotationRecommended: z.boolean(),
  revocationLimitation: RevocationLimitationSchema,
})

export const RotationOptionsRequestSchema = EmptyRequestSchema
export const RotationOptionsResponseSchema = strictObject({
  walletId: WalletIdSchema,
  currentWalletVersion: z.number().int().positive(),
  currentDekId: DekIdSchema,
  ...WalletCiphertextSchema,
  activeCredentials: nonemptyReadonlyArray(
    strictObject({ type: z.literal("public-key"), id: CredentialIdSchema }),
  ),
  recoveryWrappings: readonlyArray(RecoveryWrappingSchema),
})

export const RotationCompleteRequestSchema = serverRequest({
  expectedWalletVersion: z.number().int().positive(),
  ...WalletCiphertextSchema,
  activeKeyWrappings: nonemptyReadonlyArray(KeyWrappingSchema),
  activeRecoveryWrappings: readonlyArray(RecoveryWrappingSchema),
})
export const RotationCompleteResponseSchema = strictObject({
  rotated: z.literal(true),
  walletId: WalletIdSchema,
  walletVersion: z.number().int().positive(),
  dekId: DekIdSchema,
})

export const TransactionReauthEventsRequestSchema = serverRequest({
  challengeId: ChallengeIdSchema,
  credentialId: CredentialIdSchema,
  proofHash: Sha256Base64UrlSchema,
  assertionResponse: AssertionResponseSchema,
  reauthenticatedAt: IsoDateTimeSchema,
})
export const TransactionReauthEventsResponseSchema = strictObject({
  recorded: z.literal(true),
  challengeId: ChallengeIdSchema,
})

export type RecoveryWrappingsRequest = z.infer<typeof RecoveryWrappingsRequestSchema>
export type RecoveryWrappingsResponse = z.infer<typeof RecoveryWrappingsResponseSchema>
export type RecoveryOptionsResponse = z.infer<typeof RecoveryOptionsResponseSchema>
export type RecoveryCompleteRequest = z.infer<typeof RecoveryCompleteRequestSchema>
export type RecoveryCompleteResponse = z.infer<typeof RecoveryCompleteResponseSchema>
export type CredentialRevokeRequest = z.infer<typeof CredentialRevokeRequestSchema>
export type CredentialRevokeResponse = z.infer<typeof CredentialRevokeResponseSchema>
export type RotationOptionsResponse = z.infer<typeof RotationOptionsResponseSchema>
export type RotationCompleteRequest = z.infer<typeof RotationCompleteRequestSchema>
export type RotationCompleteResponse = z.infer<typeof RotationCompleteResponseSchema>
