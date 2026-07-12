import type { Base64UrlString } from "../../../../packages/protocol/src/base64url.ts"
import {
  type CredentialId,
  type PairingId,
  type UserId,
  type WalletId,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import type { KeyWrappingWrite } from "../repositories/wallet-key-wrappings-repository.ts"
import type { StoredWallet } from "../repositories/wallets-repository.ts"
import type { StoredWebAuthnCredential } from "../repositories/webauthn-credentials-repository.ts"
import type { Clock } from "../time.ts"
import type { AssertionVerifier } from "../webauthn/assertion-verifier.ts"
import type { RpConfig } from "../webauthn/rp-config.ts"
import { canonicalTranscriptHash, pairingTransferAad } from "./client-crypto.ts"
import { PairingError } from "./errors.ts"
import { pairingKeyWrappingFor } from "./key-wrapping.ts"
import type {
  PairingApproveRequest,
  PairingApproveResponse,
  PairingCompleteRequest,
  PairingCompleteResponse,
  PairingDekTransferRequest,
  PairingDekTransferResponse,
  PairingJoinRequest,
  PairingJoinResponse,
  PairingSessionsRequest,
  PairingSessionsResponse,
} from "./schema-types.ts"
import { createPairingSession, verifyPairingCreateCredential } from "./service-create.ts"
import {
  hashJson,
  joinedResponse,
  preRegistrationTranscript,
  transcriptMatchesSession,
} from "./service-material.ts"

export type PairingStatus = "created" | "joined" | "approved" | "dek_transferred" | "completed"

export type StoredPairingSession = {
  readonly id: PairingId
  readonly userId: UserId
  readonly walletId: WalletId
  readonly walletVersion: number
  readonly d1DeviceName: string
  readonly d2DeviceName: string | null
  readonly oldCredentialId: CredentialId
  readonly newCredentialId: CredentialId | null
  readonly d1PublicKey: Base64UrlString
  readonly d2PublicKey: Base64UrlString | null
  readonly preRegistrationTranscriptHash: Base64UrlString | null
  readonly transferTranscriptHash: Base64UrlString | null
  readonly encryptedDekPayload: Base64UrlString | null
  readonly encryptedDekPayloadNonce: Base64UrlString | null
  readonly encryptedDekPayloadAad: Base64UrlString | null
  readonly encryptedDekPayloadHash: Base64UrlString | null
  readonly status: PairingStatus
  readonly expiresAtMs: number
}

export type StoredPairingKeyWrapping = KeyWrappingWrite

export interface PairingStore {
  findWallet(userId: UserId, walletId: WalletId): Promise<StoredWallet | undefined>
  findCredential(
    userId: UserId,
    credentialId: CredentialId,
  ): Promise<StoredWebAuthnCredential | undefined>
  updateCredentialAfterAssertion(input: {
    readonly userId: UserId
    readonly credentialId: CredentialId
    readonly expectedSignCount: number
    readonly nextSignCount: number
    readonly reliability: StoredWebAuthnCredential["signCountReliability"]
    readonly usedAt: Date
  }): Promise<boolean>
  insertSession(session: StoredPairingSession): Promise<boolean>
  findSession(userId: UserId, pairingId: PairingId): Promise<StoredPairingSession | undefined>
  saveSession(session: StoredPairingSession): Promise<boolean>
  completeSession(input: {
    readonly session: StoredPairingSession
    readonly keyWrapping: StoredPairingKeyWrapping
  }): Promise<boolean>
}

export class PairingService {
  readonly #store: PairingStore
  readonly #clock: Clock
  readonly #assertionVerifier: AssertionVerifier
  readonly #rpConfig: RpConfig

  constructor(options: {
    readonly store: PairingStore
    readonly clock: Clock
    readonly assertionVerifier: AssertionVerifier
    readonly rpConfig: RpConfig
  }) {
    this.#store = options.store
    this.#clock = options.clock
    this.#assertionVerifier = options.assertionVerifier
    this.#rpConfig = options.rpConfig
  }

  async create(
    userId: UserId,
    walletId: WalletId,
    request: PairingSessionsRequest,
  ): Promise<PairingSessionsResponse> {
    const wallet = await this.#store.findWallet(userId, walletId)
    if (wallet === undefined || wallet.status !== "active")
      throw new PairingError("wallet_not_found")
    const credential = await verifyPairingCreateCredential({
      store: this.#store,
      assertionVerifier: this.#assertionVerifier,
      clock: this.#clock,
      userId,
      recentAssertion: request.recentAssertion,
    })
    const created = createPairingSession({
      userId,
      walletId,
      wallet,
      credential,
      request,
      nowMs: this.#clock.nowMs(),
    })
    const inserted = await this.#store.insertSession(created.session)
    if (!inserted) throw new PairingError("pairing_state_conflict")
    return created.response
  }

  async join(userId: UserId, request: PairingJoinRequest): Promise<PairingJoinResponse> {
    const session = await this.requireLiveSession(userId, request.sessionId)
    if (session.status === "joined" && session.d2PublicKey === request.d2EphemeralPublicKey) {
      return joinedResponse(session)
    }
    if (session.status !== "created") throw new PairingError("pairing_state_conflict")
    const transcript = preRegistrationTranscript(session, request)
    const joined = {
      ...session,
      d2DeviceName: request.d2DeviceName,
      d2PublicKey: request.d2EphemeralPublicKey,
      preRegistrationTranscriptHash: hashJson(transcript),
      status: "joined" as const,
    }
    const saved = await this.#store.saveSession(joined)
    if (!saved) throw new PairingError("pairing_state_conflict")
    return joinedResponse(joined)
  }

  async approve(userId: UserId, request: PairingApproveRequest): Promise<PairingApproveResponse> {
    const session = await this.requireLiveSession(userId, request.sessionId)
    if (
      session.status === "approved" &&
      session.preRegistrationTranscriptHash === request.preRegistrationTranscriptHash
    ) {
      return { approved: true, sessionId: request.sessionId, state: "approved" }
    }
    if (session.status !== "joined") throw new PairingError("pairing_state_conflict")
    if (session.preRegistrationTranscriptHash !== request.preRegistrationTranscriptHash) {
      throw new PairingError("pairing_sas_mismatch")
    }
    const saved = await this.#store.saveSession({ ...session, status: "approved" })
    if (!saved) throw new PairingError("pairing_state_conflict")
    return { approved: true, sessionId: request.sessionId, state: "approved" }
  }

  async transfer(
    userId: UserId,
    request: PairingDekTransferRequest,
  ): Promise<PairingDekTransferResponse> {
    const session = await this.requireLiveSession(userId, request.sessionId)
    if (
      session.status === "dek_transferred" &&
      session.transferTranscriptHash === request.transferTranscriptHash
    ) {
      return { accepted: true, sessionId: request.sessionId, state: "dek_transferred" }
    }
    if (session.status !== "approved") throw new PairingError("pairing_state_conflict")
    if (!transcriptMatchesSession(session, request.transferTranscript)) {
      throw new PairingError("pairing_transcript_mismatch")
    }
    if (
      canonicalTranscriptHash(request.transferTranscript) !== request.transferTranscriptHash ||
      pairingTransferAad(request.transferTranscript) !== request.encryptedDekPayloadAad
    ) {
      throw new PairingError("pairing_transcript_mismatch")
    }
    const saved = await this.#store.saveSession({
      ...session,
      newCredentialId: request.transferTranscript.newCredentialId,
      transferTranscriptHash: request.transferTranscriptHash,
      encryptedDekPayload: request.encryptedDekPayload,
      encryptedDekPayloadNonce: request.encryptedDekPayloadNonce,
      encryptedDekPayloadAad: request.encryptedDekPayloadAad,
      encryptedDekPayloadHash: request.encryptedDekPayloadHash,
      status: "dek_transferred",
    })
    if (!saved) throw new PairingError("pairing_state_conflict")
    return { accepted: true, sessionId: request.sessionId, state: "dek_transferred" }
  }

  async complete(
    userId: UserId,
    request: PairingCompleteRequest,
  ): Promise<PairingCompleteResponse> {
    const session = await this.requireLiveSession(userId, request.sessionId)
    if (session.status !== "dek_transferred") throw new PairingError("pairing_state_conflict")
    if (session.transferTranscriptHash !== request.transferTranscriptHash) {
      throw new PairingError("pairing_transcript_mismatch")
    }
    if (session.newCredentialId !== request.keyWrapping.credentialId) {
      throw new PairingError("pairing_credential_mismatch")
    }
    const wallet = await this.#store.findWallet(userId, session.walletId)
    if (
      wallet === undefined ||
      wallet.status !== "active" ||
      wallet.walletVersion !== session.walletVersion ||
      wallet.dekId === null
    ) {
      throw new PairingError("pairing_state_conflict")
    }
    const credential = await this.#store.findCredential(userId, request.keyWrapping.credentialId)
    if (credential === undefined || credential.revokedAt !== null) {
      throw new PairingError("credential_map_mismatch")
    }
    const completed = await this.#store.completeSession({
      session: { ...session, status: "completed" },
      keyWrapping: pairingKeyWrappingFor({
        userId,
        session,
        dekId: wallet.dekId,
        keyWrapping: request.keyWrapping,
        rpId: primaryRpId(this.#rpConfig),
      }),
    })
    if (!completed) throw new PairingError("pairing_state_conflict")
    return {
      completed: true,
      sessionId: request.sessionId,
      credentialId: request.keyWrapping.credentialId,
      wrappingVersion: WrappingVersionSchema.parse(request.keyWrapping.wrappingVersion),
    }
  }

  async requireLiveSession(userId: UserId, pairingId: PairingId): Promise<StoredPairingSession> {
    const session = await this.#store.findSession(userId, pairingId)
    if (session === undefined) throw new PairingError("pairing_session_not_found")
    if (session.expiresAtMs <= this.#clock.nowMs())
      throw new PairingError("pairing_session_expired")
    return session
  }
}

function primaryRpId(rpConfig: RpConfig): string {
  const rpId = rpConfig.rpIds[0]
  if (rpId === undefined) throw new PairingError("pairing_state_conflict")
  return rpId
}
