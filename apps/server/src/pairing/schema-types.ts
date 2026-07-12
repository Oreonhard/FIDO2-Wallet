import type { z } from "zod"
import {
  PairingApproveRequestSchema,
  type PairingApproveResponseSchema,
  PairingCompleteRequestSchema,
  type PairingCompleteResponseSchema,
  PairingDekTransferRequestSchema,
  type PairingDekTransferResponseSchema,
  PairingJoinRequestSchema,
  type PairingJoinResponseSchema,
  PairingPreRegistrationTranscriptSchema,
  PairingQrPayloadSchema,
  PairingSessionsRequestSchema,
  type PairingSessionsResponseSchema,
  PairingTransferTranscriptSchema,
} from "../../../../packages/protocol/src/pairing-schemas.ts"

export {
  PairingApproveRequestSchema,
  PairingCompleteRequestSchema,
  PairingDekTransferRequestSchema,
  PairingJoinRequestSchema,
  PairingPreRegistrationTranscriptSchema,
  PairingQrPayloadSchema,
  PairingSessionsRequestSchema,
  PairingTransferTranscriptSchema,
}

export type PairingApproveRequest = z.infer<typeof PairingApproveRequestSchema>
export type PairingApproveResponse = z.infer<typeof PairingApproveResponseSchema>
export type PairingCompleteRequest = z.infer<typeof PairingCompleteRequestSchema>
export type PairingCompleteResponse = z.infer<typeof PairingCompleteResponseSchema>
export type PairingDekTransferRequest = z.infer<typeof PairingDekTransferRequestSchema>
export type PairingDekTransferResponse = z.infer<typeof PairingDekTransferResponseSchema>
export type PairingJoinRequest = z.infer<typeof PairingJoinRequestSchema>
export type PairingJoinResponse = z.infer<typeof PairingJoinResponseSchema>
export type PairingPreRegistrationTranscript = z.infer<
  typeof PairingPreRegistrationTranscriptSchema
>
export type PairingQrPayload = z.infer<typeof PairingQrPayloadSchema>
export type PairingSessionsRequest = z.infer<typeof PairingSessionsRequestSchema>
export type PairingSessionsResponse = z.infer<typeof PairingSessionsResponseSchema>
export type PairingTransferTranscript = z.infer<typeof PairingTransferTranscriptSchema>
