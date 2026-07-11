import type { z } from "zod"
import {
  CredentialRevokeRequestSchema,
  CredentialRevokeResponseSchema,
  DevSessionsRequestSchema,
  DevSessionsResponseSchema,
  RecoveryCompleteRequestSchema,
  RecoveryCompleteResponseSchema,
  RecoveryOptionsRequestSchema,
  RecoveryOptionsResponseSchema,
  RecoveryWrappingsRequestSchema,
  RecoveryWrappingsResponseSchema,
  RotationCompleteRequestSchema,
  RotationCompleteResponseSchema,
  RotationOptionsRequestSchema,
  RotationOptionsResponseSchema,
  TransactionReauthEventsRequestSchema,
  TransactionReauthEventsResponseSchema,
} from "./future-schemas.ts"
import {
  PairingApproveRequestSchema,
  PairingApproveResponseSchema,
  PairingCompleteRequestSchema,
  PairingCompleteResponseSchema,
  PairingDekTransferRequestSchema,
  PairingDekTransferResponseSchema,
  PairingJoinRequestSchema,
  PairingJoinResponseSchema,
  PairingSessionsRequestSchema,
  PairingSessionsResponseSchema,
} from "./pairing-schemas.ts"
import {
  PrfSelfTestOptionsRequestSchema,
  PrfSelfTestOptionsResponseSchema,
  PrfSelfTestVerifyRequestSchema,
  PrfSelfTestVerifyResponseSchema,
  RegistrationVerifyRequestSchema,
  RegistrationVerifyResponseSchema,
  UnlockOptionsRequestSchema,
  UnlockOptionsResponseSchema,
  UnlockVerifyRequestSchema,
  UnlockVerifyResponseSchema,
  WalletCompleteRequestSchema,
  WalletCompleteResponseSchema,
  WalletInitRequestSchema,
  WalletInitResponseSchema,
} from "./schemas.ts"

export const PROTOCOL_ENDPOINTS = {
  walletInit: "POST /v1/wallets/init",
  registrationVerify: "POST /v1/webauthn/registration/verify",
  prfSelfTestOptions: "POST /v1/wallets/:walletId/prf-self-test/options",
  prfSelfTestVerify: "POST /v1/wallets/:walletId/prf-self-test/verify",
  walletComplete: "POST /v1/wallets/:walletId/complete",
  unlockOptions: "POST /v1/wallets/:walletId/unlock/options",
  unlockVerify: "POST /v1/wallets/:walletId/unlock/verify",
  devSessions: "POST /v1/dev/sessions",
  recoveryWrappings: "POST /v1/wallets/:walletId/recovery/wrappings",
  recoveryOptions: "POST /v1/wallets/:walletId/recovery/options",
  recoveryComplete: "POST /v1/wallets/:walletId/recovery/complete",
  pairingSessions: "POST /v1/wallets/:walletId/pairing/sessions",
  pairingJoin: "POST /v1/pairing/:sessionId/join",
  pairingApprove: "POST /v1/pairing/:sessionId/approve",
  pairingDekTransfer: "POST /v1/pairing/:sessionId/dek-transfer",
  pairingComplete: "POST /v1/pairing/:sessionId/complete",
  credentialRevoke: "POST /v1/wallets/:walletId/credentials/:credentialId/revoke",
  rotationOptions: "POST /v1/wallets/:walletId/rotation/options",
  rotationComplete: "POST /v1/wallets/:walletId/rotation/complete",
  transactionReauthEvents: "POST /v1/wallets/:walletId/transactions/reauth-events",
} as const

export type ProtocolEndpointId = keyof typeof PROTOCOL_ENDPOINTS
export type ProtocolEndpoint = (typeof PROTOCOL_ENDPOINTS)[ProtocolEndpointId]

export type ProtocolEndpointContract = {
  readonly id: ProtocolEndpointId
  readonly method: "POST"
  readonly path: string
  readonly request: z.ZodType
  readonly response: z.ZodType
  readonly requiredRequestKey: string | undefined
  readonly requiredResponseKey: string
}

function contract(input: {
  readonly id: ProtocolEndpointId
  readonly request: z.ZodType
  readonly response: z.ZodType
  readonly requiredRequestKey?: string
  readonly requiredResponseKey: string
}): ProtocolEndpointContract {
  const endpoint = PROTOCOL_ENDPOINTS[input.id]
  return {
    id: input.id,
    method: "POST",
    path: endpoint.slice("POST ".length),
    request: input.request,
    response: input.response,
    requiredRequestKey: input.requiredRequestKey,
    requiredResponseKey: input.requiredResponseKey,
  }
}

export const PROTOCOL_ENDPOINT_REGISTRY = {
  walletInit: contract({
    id: "walletInit",
    request: WalletInitRequestSchema,
    response: WalletInitResponseSchema,
    requiredRequestKey: "purpose",
    requiredResponseKey: "serverRandom",
  }),
  registrationVerify: contract({
    id: "registrationVerify",
    request: RegistrationVerifyRequestSchema,
    response: RegistrationVerifyResponseSchema,
    requiredRequestKey: "registrationResponse",
    requiredResponseKey: "registered",
  }),
  prfSelfTestOptions: contract({
    id: "prfSelfTestOptions",
    request: PrfSelfTestOptionsRequestSchema,
    response: PrfSelfTestOptionsResponseSchema,
    requiredResponseKey: "challenge",
  }),
  prfSelfTestVerify: contract({
    id: "prfSelfTestVerify",
    request: PrfSelfTestVerifyRequestSchema,
    response: PrfSelfTestVerifyResponseSchema,
    requiredRequestKey: "assertionResponse",
    requiredResponseKey: "verified",
  }),
  walletComplete: contract({
    id: "walletComplete",
    request: WalletCompleteRequestSchema,
    response: WalletCompleteResponseSchema,
    requiredRequestKey: "keyWrapping",
    requiredResponseKey: "created",
  }),
  unlockOptions: contract({
    id: "unlockOptions",
    request: UnlockOptionsRequestSchema,
    response: UnlockOptionsResponseSchema,
    requiredResponseKey: "allowCredentials",
  }),
  unlockVerify: contract({
    id: "unlockVerify",
    request: UnlockVerifyRequestSchema,
    response: UnlockVerifyResponseSchema,
    requiredRequestKey: "assertionResponse",
    requiredResponseKey: "encryptedWalletBlob",
  }),
  devSessions: contract({
    id: "devSessions",
    request: DevSessionsRequestSchema,
    response: DevSessionsResponseSchema,
    requiredRequestKey: "userId",
    requiredResponseKey: "accessToken",
  }),
  recoveryWrappings: contract({
    id: "recoveryWrappings",
    request: RecoveryWrappingsRequestSchema,
    response: RecoveryWrappingsResponseSchema,
    requiredRequestKey: "wrappedDEK",
    requiredResponseKey: "stored",
  }),
  recoveryOptions: contract({
    id: "recoveryOptions",
    request: RecoveryOptionsRequestSchema,
    response: RecoveryOptionsResponseSchema,
    requiredResponseKey: "recoveryWrappings",
  }),
  recoveryComplete: contract({
    id: "recoveryComplete",
    request: RecoveryCompleteRequestSchema,
    response: RecoveryCompleteResponseSchema,
    requiredRequestKey: "keyWrapping",
    requiredResponseKey: "recovered",
  }),
  pairingSessions: contract({
    id: "pairingSessions",
    request: PairingSessionsRequestSchema,
    response: PairingSessionsResponseSchema,
    requiredRequestKey: "recentAssertion",
    requiredResponseKey: "sessionId",
  }),
  pairingJoin: contract({
    id: "pairingJoin",
    request: PairingJoinRequestSchema,
    response: PairingJoinResponseSchema,
    requiredRequestKey: "d2EphemeralPublicKey",
    requiredResponseKey: "preRegistrationTranscript",
  }),
  pairingApprove: contract({
    id: "pairingApprove",
    request: PairingApproveRequestSchema,
    response: PairingApproveResponseSchema,
    requiredRequestKey: "sasConfirmed",
    requiredResponseKey: "approved",
  }),
  pairingDekTransfer: contract({
    id: "pairingDekTransfer",
    request: PairingDekTransferRequestSchema,
    response: PairingDekTransferResponseSchema,
    requiredRequestKey: "transferTranscript",
    requiredResponseKey: "accepted",
  }),
  pairingComplete: contract({
    id: "pairingComplete",
    request: PairingCompleteRequestSchema,
    response: PairingCompleteResponseSchema,
    requiredRequestKey: "keyWrapping",
    requiredResponseKey: "completed",
  }),
  credentialRevoke: contract({
    id: "credentialRevoke",
    request: CredentialRevokeRequestSchema,
    response: CredentialRevokeResponseSchema,
    requiredRequestKey: "reason",
    requiredResponseKey: "revoked",
  }),
  rotationOptions: contract({
    id: "rotationOptions",
    request: RotationOptionsRequestSchema,
    response: RotationOptionsResponseSchema,
    requiredResponseKey: "currentWalletVersion",
  }),
  rotationComplete: contract({
    id: "rotationComplete",
    request: RotationCompleteRequestSchema,
    response: RotationCompleteResponseSchema,
    requiredRequestKey: "activeKeyWrappings",
    requiredResponseKey: "rotated",
  }),
  transactionReauthEvents: contract({
    id: "transactionReauthEvents",
    request: TransactionReauthEventsRequestSchema,
    response: TransactionReauthEventsResponseSchema,
    requiredRequestKey: "proofHash",
    requiredResponseKey: "recorded",
  }),
} satisfies Record<ProtocolEndpointId, ProtocolEndpointContract>
