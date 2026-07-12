import { Buffer } from "node:buffer"
import Fastify from "fastify"
import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { installAuthSessionRequestDecoration } from "../../src/auth/auth-session-middleware.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import { createInMemoryPairingService } from "../../src/pairing/in-memory.ts"
import { registerPairingRoutes } from "../../src/pairing/routes.ts"
import { InMemoryWebAuthnChallengesRepository } from "../../src/repositories/webauthn-challenges-repository.ts"
import { expectedPrfInput, walletKekInfo } from "../../src/wallet-completion/material.ts"
import {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationWalletsRepository,
} from "../../src/wallet-registration/in-memory.ts"
import { FakeClock } from "./fake-clock.ts"
import { pairingRpConfig, seedPairingCredentials } from "./pairing-webauthn-fixture.ts"

export const USER = UserIdSchema.parse("user_pairing")
export const WALLET = WalletIdSchema.parse("wallet_pairing")
export const OLD_CREDENTIAL = CredentialIdSchema.parse("cred_pairing_old")
export const NEW_CREDENTIAL = CredentialIdSchema.parse("cred_pairing_new")
export const DEK = DekIdSchema.parse("dek_pairing")
export const PUBLIC_KEY_D1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
export const PUBLIC_KEY_D2 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
export const HASH = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
export const NONCE = "AwMDAwMDAwMDAwMD"
export const CIPHERTEXT = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
export const RP_ID = "wallet.example.test"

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

export async function pairingFixture() {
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

export function keyWrapping() {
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
