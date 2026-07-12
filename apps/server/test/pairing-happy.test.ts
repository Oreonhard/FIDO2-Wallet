import { Buffer } from "node:buffer"
import Fastify from "fastify"
import { describe, expect, it } from "vitest"
import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../packages/protocol/src/index.ts"
import { installAuthSessionRequestDecoration } from "../src/auth/auth-session-middleware.ts"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import { canonicalTranscriptHash, pairingTransferAad } from "../src/pairing/client-crypto.ts"
import { createInMemoryPairingService } from "../src/pairing/in-memory.ts"
import { registerPairingRoutes } from "../src/pairing/routes.ts"
import type { PairingJoinResponse } from "../src/pairing/schema-types.ts"
import { InMemoryWebAuthnChallengesRepository } from "../src/repositories/webauthn-challenges-repository.ts"
import { expectedPrfInput, walletKekInfo } from "../src/wallet-completion/material.ts"
import {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationWalletsRepository,
} from "../src/wallet-registration/in-memory.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import { pairingRpConfig, seedPairingCredentials } from "./helpers/pairing-webauthn-fixture.ts"

const USER = UserIdSchema.parse("user_pairing")
const WALLET = WalletIdSchema.parse("wallet_pairing")
const OLD_CREDENTIAL = CredentialIdSchema.parse("cred_pairing_old")
const NEW_CREDENTIAL = CredentialIdSchema.parse("cred_pairing_new")
const DEK = DekIdSchema.parse("dek_pairing")
const PUBLIC_KEY_D1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const PUBLIC_KEY_D2 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
const HASH = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
const NONCE = "AwMDAwMDAwMDAwMD"
const CIPHERTEXT = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
const RP_ID = "wallet.example.test"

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

describe("pairing happy path", () => {
  it("Given an authenticated wallet owner When create join approve relay and complete run Then only opaque ciphertext is relayed and D2 wrapping is stored", async () => {
    // Given
    const fixture = await pairingFixture()

    // When
    const created = await fixture.inject({
      method: "POST",
      url: `/v1/wallets/${WALLET}/pairing/sessions`,
      payload: {
        d1DeviceName: "iPhone 16 Pro",
        d1EphemeralPublicKey: PUBLIC_KEY_D1,
        recentAssertion: fixture.recentAssertion(),
      },
    })
    const sessionId = created.json<{ readonly sessionId: string }>().sessionId
    const joined = await fixture.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/join`,
      payload: {
        sessionId,
        d2DeviceName: "iPad Pro",
        d2EphemeralPublicKey: PUBLIC_KEY_D2,
      },
    })
    const joinBody = joined.json<PairingJoinResponse>()
    const approved = await fixture.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/approve`,
      payload: {
        sessionId,
        preRegistrationTranscriptHash: joinBody.preRegistrationTranscriptHash,
        sasConfirmed: true,
      },
    })
    const transferTranscript = {
      ...joinBody.preRegistrationTranscript,
      newCredentialId: NEW_CREDENTIAL,
    }
    const transferTranscriptHash = canonicalTranscriptHash(transferTranscript)
    const transferred = await fixture.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/dek-transfer`,
      payload: {
        sessionId,
        transferTranscript,
        transferTranscriptHash,
        encryptedDekPayload: CIPHERTEXT,
        encryptedDekPayloadNonce: NONCE,
        encryptedDekPayloadAad: pairingTransferAad(transferTranscript),
        encryptedDekPayloadHash: HASH,
      },
    })
    const completed = await fixture.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/complete`,
      payload: {
        sessionId,
        transferTranscriptHash,
        keyWrapping: keyWrapping(),
      },
    })

    // Then
    expect(created.statusCode).toBe(201)
    expect(joined.statusCode).toBe(200)
    expect(approved.statusCode).toBe(200)
    expect(transferred.statusCode).toBe(200)
    expect(completed.statusCode).toBe(200)
    expect(completed.json()).toMatchObject({
      completed: true,
      sessionId,
      credentialId: NEW_CREDENTIAL,
      wrappingVersion: 1,
    })
    expect(JSON.stringify(fixture.service.snapshot())).not.toMatch(
      /walletDEK|rawDEK|sharedSecret|plaintext|secret/iu,
    )
    expect(fixture.service.snapshot().keyWrappings).toEqual([
      expect.objectContaining({
        credentialId: NEW_CREDENTIAL,
        wrappedDek: keyWrapping().wrappedDEK,
      }),
    ])
  })

  it("Given a fake recent assertion When creating a pairing session Then the server rejects it before persisting a session", async () => {
    // Given
    const fixture = await pairingFixture()
    const assertion = fixture.recentAssertion()

    // When
    const created = await fixture.inject({
      method: "POST",
      url: `/v1/wallets/${WALLET}/pairing/sessions`,
      payload: {
        d1DeviceName: "iPhone 16 Pro",
        d1EphemeralPublicKey: PUBLIC_KEY_D1,
        recentAssertion: {
          ...assertion,
          assertionResponse: {
            id: "assertion-id",
            rawId: "assertion-id",
            type: "public-key",
            response: {
              clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
              authenticatorData: "AQID",
              signature: "BAUG",
            },
            clientExtensionResults: {},
          },
        },
      },
    })

    // Then
    expect(created.statusCode).toBe(400)
    expect(created.json()).toMatchObject({
      error: { code: "assertion_invalid" },
    })
    expect(fixture.service.snapshot().sessions).toEqual([])
  })
})

async function pairingFixture() {
  const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const auth = new InMemoryAuthSessionProvider()
  const wallets = new InMemoryWalletRegistrationWalletsRepository()
  const credentials = new InMemoryWalletRegistrationCredentialsRepository()
  const challengeRepository = new InMemoryWebAuthnChallengesRepository()
  await wallets.create({ id: WALLET, userId: USER, status: "initializing" })
  await wallets.completeInitial({
    userId: USER,
    walletId: WALLET,
    expectedWalletVersion: 1,
    ciphertext: {
      encryptedBlob: CIPHERTEXT,
      encryptedBlobNonce: NONCE,
      encryptedBlobAadHash: HASH,
      blobVersion: 1,
      aeadAlg: "AES-GCM-256",
      dekId: DEK,
    },
  })
  const webauthn = await seedPairingCredentials({
    userId: USER,
    oldCredentialId: OLD_CREDENTIAL,
    newCredentialId: NEW_CREDENTIAL,
    credentials,
    challengeRepository,
    clock,
  })
  const issued = await auth.issueDevSession({ userId: USER, expiresAtMs: clock.nowMs() + 60_000 })
  const service = createInMemoryPairingService({
    wallets,
    credentials,
    challengeRepository,
    clock,
    rpConfig: pairingRpConfig(),
  })
  const app = Fastify()
  installAuthSessionRequestDecoration(app)
  registerPairingRoutes(app, { sessionProvider: auth, clock, service })
  return {
    service,
    recentAssertion: webauthn.recentAssertion,
    inject: (request: InjectInput): Promise<InjectResponse> =>
      app.inject({
        ...request,
        headers: { authorization: `Bearer ${issued.token}`, ...request.headers },
      }),
  }
}

function keyWrapping() {
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const prfInput = expectedPrfInput({
    userId: USER,
    walletId: WALLET,
    credentialId: NEW_CREDENTIAL,
    wrappingVersion,
    rpId: RP_ID,
  })
  const kdfInfo = walletKekInfo({
    rpId: RP_ID,
    userId: USER,
    walletId: WALLET,
    credentialId: NEW_CREDENTIAL,
    wrappingVersion,
  })
  const prfInputHash = encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url")))
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8")))
  return {
    credentialId: NEW_CREDENTIAL,
    prfInput,
    kdfAlg: "HKDF-SHA256",
    kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: CIPHERTEXT,
    wrappedDEKNonce: NONCE,
    wrappedDEKAad: encodeBytesToBase64Url(
      createDekWrappingAad({
        purpose: "wallet-dek-wrap",
        rp_id: RP_ID,
        user_id: USER,
        wallet_id: WALLET,
        credential_id: NEW_CREDENTIAL,
        prf_input_hash: prfInputHash,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_info_hash: kdfInfoHash,
        dek_id: DEK,
      }).hash,
    ),
  } as const
}
