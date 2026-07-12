import { createHash } from "node:crypto"
import {
  type Base64UrlString,
  encodeBytesToBase64Url,
} from "../../../../packages/protocol/src/base64url.ts"
import { canonicalizeJson } from "../../../../packages/protocol/src/canonical-json.ts"
import { PairingError } from "./errors.ts"
import type {
  PairingJoinRequest,
  PairingJoinResponse,
  PairingPreRegistrationTranscript,
  PairingQrPayload,
  PairingSessionsResponse,
  PairingTransferTranscript,
} from "./schema-types.ts"
import { PairingQrPayloadSchema } from "./schema-types.ts"
import type { StoredPairingSession } from "./service.ts"

export function preRegistrationTranscript(
  session: StoredPairingSession,
  request: PairingJoinRequest,
): PairingPreRegistrationTranscript {
  return {
    protocol: "wallet-pairing:v1",
    sessionId: session.id,
    walletId: session.walletId,
    walletVersion: session.walletVersion,
    d1EphemeralPublicKey: session.d1PublicKey,
    d2EphemeralPublicKey: request.d2EphemeralPublicKey,
    d1DeviceName: session.d1DeviceName,
    d2DeviceName: request.d2DeviceName,
  }
}

export function joinedResponse(session: StoredPairingSession): PairingJoinResponse {
  if (
    session.d2DeviceName === null ||
    session.d2PublicKey === null ||
    session.preRegistrationTranscriptHash === null
  ) {
    throw new PairingError("pairing_state_conflict")
  }
  return {
    preRegistrationTranscript: {
      protocol: "wallet-pairing:v1",
      sessionId: session.id,
      walletId: session.walletId,
      walletVersion: session.walletVersion,
      d1EphemeralPublicKey: session.d1PublicKey,
      d2EphemeralPublicKey: session.d2PublicKey,
      d1DeviceName: session.d1DeviceName,
      d2DeviceName: session.d2DeviceName,
    },
    preRegistrationTranscriptHash: session.preRegistrationTranscriptHash,
    state: "joined",
    expiresAt: new Date(session.expiresAtMs).toISOString(),
  }
}

export function pairingQrPayloadHash(input: {
  readonly sessionId: PairingSessionsResponse["sessionId"]
  readonly walletId: PairingSessionsResponse["walletId"]
  readonly walletVersion: PairingSessionsResponse["walletVersion"]
  readonly d1EphemeralPublicKey: PairingSessionsResponse["d1EphemeralPublicKey"]
  readonly d1DeviceName: string
  readonly expiresAt: PairingSessionsResponse["expiresAt"]
}): PairingSessionsResponse["pairingQrPayloadHash"] {
  const payload: PairingQrPayload = PairingQrPayloadSchema.parse({
    d1DeviceName: input.d1DeviceName,
    d1EphemeralPublicKey: input.d1EphemeralPublicKey,
    expiresAt: input.expiresAt,
    protocol: "wallet-pairing-qr:v1",
    sessionId: input.sessionId,
    walletId: input.walletId,
    walletVersion: input.walletVersion,
  })
  return hashJson(payload)
}

export function transcriptMatchesSession(
  session: StoredPairingSession,
  transcript: PairingTransferTranscript,
): boolean {
  const expectedPreRegistrationHash = hashJson({
    protocol: transcript.protocol,
    sessionId: transcript.sessionId,
    walletId: transcript.walletId,
    walletVersion: transcript.walletVersion,
    d1EphemeralPublicKey: transcript.d1EphemeralPublicKey,
    d2EphemeralPublicKey: transcript.d2EphemeralPublicKey,
    d1DeviceName: transcript.d1DeviceName,
    d2DeviceName: transcript.d2DeviceName,
  })
  return (
    session.preRegistrationTranscriptHash !== null &&
    transcript.protocol === "wallet-pairing:v1" &&
    transcript.sessionId === session.id &&
    transcript.walletId === session.walletId &&
    transcript.walletVersion === session.walletVersion &&
    transcript.d1EphemeralPublicKey === session.d1PublicKey &&
    transcript.d2EphemeralPublicKey === session.d2PublicKey &&
    expectedPreRegistrationHash === session.preRegistrationTranscriptHash
  )
}

export function hashJson(value: unknown): Base64UrlString {
  return encodeBytesToBase64Url(createHash("sha256").update(canonicalizeJson(value)).digest())
}
