import { Buffer } from "node:buffer"
import Fastify from "fastify"
import type {
  CredentialId,
  DekId,
  UserId,
  WalletId,
} from "../../../../packages/protocol/src/ids.ts"
import { WrappingVersionSchema } from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { installAuthSessionRequestDecoration } from "../../src/auth/auth-session-middleware.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import { canonicalTranscriptHash, pairingTransferAad } from "../../src/pairing/client-crypto.ts"
import { createInMemoryPairingService } from "../../src/pairing/in-memory.ts"
import { registerPairingRoutes } from "../../src/pairing/routes.ts"
import type { PairingJoinResponse } from "../../src/pairing/schema-types.ts"
import { InMemoryWebAuthnChallengesRepository } from "../../src/repositories/webauthn-challenges-repository.ts"
import { expectedPrfInput, walletKekInfo } from "../../src/wallet-completion/material.ts"
import {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationWalletsRepository,
} from "../../src/wallet-registration/in-memory.ts"
import { FakeClock } from "./fake-clock.ts"
import { pairingRpConfig, seedPairingCredentials } from "./pairing-webauthn-fixture.ts"

type HarnessInput = {
  readonly userId: UserId
  readonly walletId: WalletId
  readonly oldCredentialId: CredentialId
  readonly newCredentialId: CredentialId
  readonly dekId: DekId
  readonly d1PublicKey: string
  readonly d2PublicKey: string
  readonly ciphertext: string
  readonly nonce: string
  readonly hash: string
  readonly rpId?: string
}

type JoinedSession = PairingJoinResponse & {
  readonly sessionId: string
}

type InjectInput = {
  readonly method: "GET" | "POST"
  readonly url: string
  readonly headers?: Record<string, string>
  readonly payload?: Record<string, unknown>
}

type InjectResponse = {
  readonly statusCode: number
  json<T = unknown>(): T
}

export async function createPairingHarness(input: HarnessInput) {
  const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const auth = new InMemoryAuthSessionProvider()
  const wallets = new InMemoryWalletRegistrationWalletsRepository()
  const credentials = new InMemoryWalletRegistrationCredentialsRepository()
  const challengeRepository = new InMemoryWebAuthnChallengesRepository()
  const rpConfig = pairingRpConfig()
  const rpId = input.rpId ?? primaryRpId(rpConfig)
  await seedWallet(input, wallets)
  const webauthn = await seedPairingCredentials({
    userId: input.userId,
    oldCredentialId: input.oldCredentialId,
    newCredentialId: input.newCredentialId,
    credentials,
    challengeRepository,
    clock,
  })
  const issued = await auth.issueDevSession({
    userId: input.userId,
    expiresAtMs: clock.nowMs() + 20 * 60_000,
  })
  const service = createInMemoryPairingService({
    wallets,
    credentials,
    challengeRepository,
    clock,
    rpConfig,
  })
  const app = Fastify()
  installAuthSessionRequestDecoration(app)
  registerPairingRoutes(app, { sessionProvider: auth, clock, service })
  let sessionId = ""
  let joined: JoinedSession | undefined
  let transferHash = ""

  return {
    clock,
    get sessionId() {
      return sessionId
    },
    get joined() {
      if (joined === undefined) throw new Error("pairing_not_joined")
      return joined
    },
    get transferHash() {
      return transferHash
    },
    inject: (request: InjectInput): Promise<InjectResponse> =>
      app.inject({
        ...request,
        headers: { authorization: `Bearer ${issued.token}`, ...request.headers },
      }),
    create: async () => {
      const response = await app.inject({
        method: "POST",
        url: `/v1/wallets/${input.walletId}/pairing/sessions`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          d1DeviceName: "iPhone 16 Pro",
          d1EphemeralPublicKey: input.d1PublicKey,
          recentAssertion: webauthn.recentAssertion(),
        },
      })
      sessionId = response.json<{ readonly sessionId: string }>().sessionId
      return response
    },
    join: async () => {
      const response = await app.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/join`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          d2DeviceName: "iPad Pro",
          d2EphemeralPublicKey: input.d2PublicKey,
        },
      })
      joined = { ...response.json<PairingJoinResponse>(), sessionId }
      return joined
    },
    approve: async () =>
      app.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/approve`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          preRegistrationTranscriptHash: requireJoined(joined).preRegistrationTranscriptHash,
          sasConfirmed: true,
        },
      }),
    transfer: async () => {
      const transferTranscript = {
        ...requireJoined(joined).preRegistrationTranscript,
        newCredentialId: input.newCredentialId,
      }
      transferHash = canonicalTranscriptHash(transferTranscript)
      return app.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/dek-transfer`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          transferTranscript,
          transferTranscriptHash: transferHash,
          encryptedDekPayload: input.ciphertext,
          encryptedDekPayloadNonce: input.nonce,
          encryptedDekPayloadAad: pairingTransferAad(transferTranscript),
          encryptedDekPayloadHash: input.hash,
        },
      })
    },
    complete: async () =>
      app.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/complete`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          transferTranscriptHash: transferHash,
          keyWrapping: harnessKeyWrapping(input, rpId),
        },
      }),
  }
}

async function seedWallet(
  input: HarnessInput,
  wallets: InMemoryWalletRegistrationWalletsRepository,
): Promise<void> {
  await wallets.create({ id: input.walletId, userId: input.userId, status: "initializing" })
  await wallets.completeInitial({
    userId: input.userId,
    walletId: input.walletId,
    expectedWalletVersion: 1,
    ciphertext: {
      encryptedBlob: input.ciphertext,
      encryptedBlobNonce: input.nonce,
      encryptedBlobAadHash: input.hash,
      blobVersion: 1,
      aeadAlg: "AES-GCM-256",
      dekId: input.dekId,
    },
  })
}

function requireJoined(joined: JoinedSession | undefined): JoinedSession {
  if (joined === undefined) throw new Error("pairing_not_joined")
  return joined
}

function harnessKeyWrapping(input: HarnessInput, rpId: string) {
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const prfInput = expectedPrfInput({
    userId: input.userId,
    walletId: input.walletId,
    credentialId: input.newCredentialId,
    wrappingVersion,
    rpId,
  })
  const kdfInfo = walletKekInfo({
    rpId,
    userId: input.userId,
    walletId: input.walletId,
    credentialId: input.newCredentialId,
    wrappingVersion,
  })
  const prfInputHash = encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url")))
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8")))
  return {
    credentialId: input.newCredentialId,
    prfInput,
    kdfAlg: "HKDF-SHA256",
    kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: input.ciphertext,
    wrappedDEKNonce: input.nonce,
    wrappedDEKAad: encodeBytesToBase64Url(
      createDekWrappingAad({
        purpose: "wallet-dek-wrap",
        rp_id: rpId,
        user_id: input.userId,
        wallet_id: input.walletId,
        credential_id: input.newCredentialId,
        prf_input_hash: prfInputHash,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_info_hash: kdfInfoHash,
        dek_id: input.dekId,
      }).hash,
    ),
  } as const
}

function primaryRpId(rpConfig: ReturnType<typeof pairingRpConfig>): string {
  const rpId = rpConfig.rpIds[0]
  if (rpId === undefined) throw new Error("missing_pairing_rp_id")
  return rpId
}
