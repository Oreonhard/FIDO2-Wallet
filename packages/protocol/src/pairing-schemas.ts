import { z } from "zod"
import { KeyWrappingSchema } from "./crypto-schemas.ts"
import {
  ChallengeIdSchema,
  CredentialIdSchema,
  PairingIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "./ids.ts"
import {
  AesGcmNonceBase64UrlSchema,
  DeviceNameSchema,
  IsoDateTimeSchema,
  PairingEncryptedDekPayloadSchema,
  Sha256Base64UrlSchema,
  serverRequest,
  strictObject,
  X25519PublicKeySchema,
} from "./schema-primitives.ts"
import { AssertionResponseSchema } from "./webauthn-schemas.ts"

const RecentAssertionProofSchema = strictObject({
  challengeId: ChallengeIdSchema,
  credentialId: CredentialIdSchema,
  assertionResponse: AssertionResponseSchema,
})

const PairingPreRegistrationTranscriptShape = {
  protocol: z.literal("wallet-pairing:v1"),
  sessionId: PairingIdSchema,
  walletId: WalletIdSchema,
  walletVersion: z.number().int().positive(),
  d1EphemeralPublicKey: X25519PublicKeySchema,
  d2EphemeralPublicKey: X25519PublicKeySchema,
  d1DeviceName: DeviceNameSchema,
  d2DeviceName: DeviceNameSchema,
} satisfies z.ZodRawShape

export const PairingQrPayloadSchema = strictObject({
  protocol: z.literal("wallet-pairing-qr:v1"),
  sessionId: PairingIdSchema,
  walletId: WalletIdSchema,
  walletVersion: z.number().int().positive(),
  d1EphemeralPublicKey: X25519PublicKeySchema,
  d1DeviceName: DeviceNameSchema,
  expiresAt: IsoDateTimeSchema,
})
export const PairingPreRegistrationTranscriptSchema = strictObject(
  PairingPreRegistrationTranscriptShape,
)
export const PairingTransferTranscriptSchema = strictObject({
  ...PairingPreRegistrationTranscriptShape,
  newCredentialId: CredentialIdSchema,
})

const PairingJoinedTranscriptPayloadShape = {
  preRegistrationTranscript: PairingPreRegistrationTranscriptSchema,
  preRegistrationTranscriptHash: Sha256Base64UrlSchema,
} satisfies z.ZodRawShape

const PairingEncryptedDekRelayShape = {
  transferTranscript: PairingTransferTranscriptSchema,
  transferTranscriptHash: Sha256Base64UrlSchema,
  encryptedDekPayload: PairingEncryptedDekPayloadSchema,
  encryptedDekPayloadNonce: AesGcmNonceBase64UrlSchema,
  encryptedDekPayloadAad: Sha256Base64UrlSchema,
} satisfies z.ZodRawShape

export const PairingSessionsRequestSchema = serverRequest({
  d1DeviceName: DeviceNameSchema,
  d1EphemeralPublicKey: X25519PublicKeySchema,
  recentAssertion: RecentAssertionProofSchema,
})
export const PairingSessionsResponseSchema = strictObject({
  sessionId: PairingIdSchema,
  walletId: WalletIdSchema,
  walletVersion: z.number().int().positive(),
  d1EphemeralPublicKey: X25519PublicKeySchema,
  pairingQrPayloadHash: Sha256Base64UrlSchema,
  state: z.literal("created"),
  expiresAt: IsoDateTimeSchema,
})

export const PairingJoinRequestSchema = serverRequest({
  sessionId: PairingIdSchema,
  d2DeviceName: DeviceNameSchema,
  d2EphemeralPublicKey: X25519PublicKeySchema,
})
export const PairingJoinResponseSchema = strictObject({
  ...PairingJoinedTranscriptPayloadShape,
  state: z.literal("joined"),
  expiresAt: IsoDateTimeSchema,
})

export const PairingJoinedEventSchema = strictObject({
  event: z.literal("pairing.joined"),
  sessionId: PairingIdSchema,
  ...PairingJoinedTranscriptPayloadShape,
  expiresAt: IsoDateTimeSchema,
}).superRefine((value, context) => {
  if (value.sessionId === value.preRegistrationTranscript.sessionId) return
  context.addIssue({
    code: "custom",
    path: ["preRegistrationTranscript", "sessionId"],
    message: "event and transcript session IDs must match",
  })
})

export const PairingApproveRequestSchema = serverRequest({
  sessionId: PairingIdSchema,
  preRegistrationTranscriptHash: Sha256Base64UrlSchema,
  sasConfirmed: z.literal(true),
})
export const PairingApproveResponseSchema = strictObject({
  approved: z.literal(true),
  sessionId: PairingIdSchema,
  state: z.literal("approved"),
})

export const PairingDekTransferRequestSchema = serverRequest({
  sessionId: PairingIdSchema,
  ...PairingEncryptedDekRelayShape,
  encryptedDekPayloadHash: Sha256Base64UrlSchema,
}).superRefine((value, context) => {
  if (value.sessionId === value.transferTranscript.sessionId) return
  context.addIssue({
    code: "custom",
    path: ["transferTranscript", "sessionId"],
    message: "request and transcript session IDs must match",
  })
})
export const PairingDekTransferResponseSchema = strictObject({
  accepted: z.literal(true),
  sessionId: PairingIdSchema,
  state: z.literal("dek_transferred"),
})

export const PairingDekTransferAvailableEventSchema = strictObject({
  event: z.literal("pairing.dek-transfer.available"),
  sessionId: PairingIdSchema,
  ...PairingEncryptedDekRelayShape,
  expiresAt: IsoDateTimeSchema,
}).superRefine((value, context) => {
  if (value.sessionId === value.transferTranscript.sessionId) return
  context.addIssue({
    code: "custom",
    path: ["transferTranscript", "sessionId"],
    message: "event and transcript session IDs must match",
  })
})

export const PairingCompleteRequestSchema = serverRequest({
  sessionId: PairingIdSchema,
  transferTranscriptHash: Sha256Base64UrlSchema,
  keyWrapping: KeyWrappingSchema,
})
export const PairingCompleteResponseSchema = strictObject({
  completed: z.literal(true),
  sessionId: PairingIdSchema,
  credentialId: CredentialIdSchema,
  wrappingVersion: WrappingVersionSchema,
})
