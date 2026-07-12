import { randomBytes } from "node:crypto"
import {
  PairingIdSchema,
  type UserId,
  type WalletId,
} from "../../../../packages/protocol/src/ids.ts"
import type { StoredWallet } from "../repositories/wallets-repository.ts"
import type { StoredWebAuthnCredential } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import type { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import { PairingError } from "./errors.ts"
import type { PairingSessionsRequest, PairingSessionsResponse } from "./schema-types.ts"
import type { PairingStore, StoredPairingSession } from "./service.ts"
import { pairingQrPayloadHash } from "./service-material.ts"

const PAIRING_TTL_MS = 5 * 60_000

export async function verifyPairingCreateCredential(input: {
  readonly store: PairingStore
  readonly assertionVerifier: AssertionVerifier
  readonly clock: Clock
  readonly userId: UserId
  readonly recentAssertion: PairingSessionsRequest["recentAssertion"]
}): Promise<StoredWebAuthnCredential> {
  const credential = await input.store.findCredential(
    input.userId,
    input.recentAssertion.credentialId,
  )
  if (credential === undefined || credential.revokedAt !== null) {
    throw new PairingError("credential_map_mismatch")
  }
  const verification = await input.assertionVerifier.verify({
    userId: input.userId,
    challengeId: input.recentAssertion.challengeId,
    credential: {
      webAuthnCredentialId: credential.webAuthnCredentialId,
      publicKey: credential.publicKeyCose,
      signCount: credential.signCount,
      deviceType: credential.backupEligible ? "multiDevice" : "singleDevice",
      credentialBackedUp: credential.backupState,
    },
    response: input.recentAssertion.assertionResponse,
  })
  const updated = await input.store.updateCredentialAfterAssertion({
    userId: input.userId,
    credentialId: credential.id,
    expectedSignCount: credential.signCount,
    nextSignCount: verification.nextSignCount,
    reliability: reliabilityForPolicy(verification.signCountPolicy),
    usedAt: new Date(input.clock.nowMs()),
  })
  if (!updated) throw new PairingError("pairing_state_conflict")
  return credential
}

export function createPairingSession(input: {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly wallet: StoredWallet
  readonly credential: StoredWebAuthnCredential
  readonly request: PairingSessionsRequest
  readonly nowMs: number
}): {
  readonly session: StoredPairingSession
  readonly response: PairingSessionsResponse
} {
  const sessionId = PairingIdSchema.parse(`pair_${randomBytes(18).toString("base64url")}`)
  const expiresAtMs = input.nowMs + PAIRING_TTL_MS
  const expiresAt = new Date(expiresAtMs).toISOString()
  const session: StoredPairingSession = {
    id: sessionId,
    userId: input.userId,
    walletId: input.walletId,
    walletVersion: input.wallet.walletVersion,
    d1DeviceName: input.request.d1DeviceName,
    d2DeviceName: null,
    oldCredentialId: input.credential.id,
    newCredentialId: null,
    d1PublicKey: input.request.d1EphemeralPublicKey,
    d2PublicKey: null,
    preRegistrationTranscriptHash: null,
    transferTranscriptHash: null,
    encryptedDekPayload: null,
    encryptedDekPayloadNonce: null,
    encryptedDekPayloadAad: null,
    encryptedDekPayloadHash: null,
    status: "created",
    expiresAtMs,
  }
  return {
    session,
    response: {
      sessionId,
      walletId: input.walletId,
      walletVersion: input.wallet.walletVersion,
      d1EphemeralPublicKey: input.request.d1EphemeralPublicKey,
      pairingQrPayloadHash: pairingQrPayloadHash({
        sessionId,
        walletId: input.walletId,
        walletVersion: input.wallet.walletVersion,
        d1EphemeralPublicKey: input.request.d1EphemeralPublicKey,
        d1DeviceName: input.request.d1DeviceName,
        expiresAt,
      }),
      state: "created",
      expiresAt,
    },
  }
}

function reliabilityForPolicy(
  policy: "advanced" | "zero_counter_unreliable" | "multi_device_counter_unreliable",
): StoredWebAuthnCredential["signCountReliability"] {
  switch (policy) {
    case "advanced":
      return "reliable"
    case "zero_counter_unreliable":
    case "multi_device_counter_unreliable":
      return "unreliable_sync_passkey"
    default:
      return assertNever(policy)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected pairing assertion policy: ${JSON.stringify(value)}`)
}
