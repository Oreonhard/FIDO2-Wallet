import { Buffer } from "node:buffer"
import type { FastifyInstance } from "fastify"
import type { Kysely } from "kysely"
import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createRecoveryWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import type { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { Database } from "../../src/db/schema.ts"
import { createPostgresPairingService } from "../../src/pairing/postgres.ts"
import { PostgresWebAuthnChallengesRepository } from "../../src/repositories/postgres-webauthn-challenges-repository.ts"
import { UsersRepository } from "../../src/repositories/users-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../../src/repositories/webauthn-credentials-repository.ts"
import { createServer } from "../../src/server.ts"
import { createPostgresRecoveryWrappingService } from "../../src/services/recovery-postgres.ts"
import { expectedPrfInput, walletKekInfo } from "../../src/wallet-completion/material.ts"
import { ChallengeService } from "../../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import type { FakeClock } from "./fake-clock.ts"
import { createTestAuthenticator } from "./webauthn-fixture.ts"

export const NOW_MS = Date.parse("2030-07-10T00:00:00.000Z")
export const USER = UserIdSchema.parse("user_wave1")
export const WALLET = WalletIdSchema.parse("wallet_wave1")
export const OLD_CREDENTIAL = CredentialIdSchema.parse("cred_wave1_old")
export const NEW_CREDENTIAL = CredentialIdSchema.parse("cred_wave1_new")
export const DEK = DekIdSchema.parse("dek_wave1")
export const HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
export const NONCE = "AAAAAAAAAAAAAAAA"
export const CIPHERTEXT = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
export const D1_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
export const D2_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

export function createPostgresFeatureApp(input: {
  readonly database: Kysely<Database>
  readonly clock: FakeClock
  readonly auth: InMemoryAuthSessionProvider
}): FastifyInstance {
  const rpConfig = createRpConfig({
    rpName: "PRF Wallet",
    rpIds: [RP_ID],
    origins: [ORIGIN],
  })
  return createServer({
    mode: "test",
    sessionProvider: input.auth,
    clock: input.clock,
    recovery: {
      service: createPostgresRecoveryWrappingService({
        database: input.database,
        clock: input.clock,
        rpConfig,
      }),
    },
    pairing: {
      service: createPostgresPairingService({
        database: input.database,
        clock: input.clock,
        rpConfig,
      }),
    },
  })
}

export async function seedActiveWallet(input: {
  readonly database: Kysely<Database>
  readonly clock: FakeClock
}): Promise<{
  readonly recentAssertion: () => {
    readonly challengeId: string
    readonly credentialId: typeof OLD_CREDENTIAL
    readonly assertionResponse: unknown
  }
}> {
  const database = input.database
  const rpConfig = createRpConfig({
    rpName: "PRF Wallet",
    rpIds: [RP_ID],
    origins: [ORIGIN],
  })
  const challenges = new ChallengeService({
    repository: new PostgresWebAuthnChallengesRepository(database, () => input.clock.nowMs()),
    clock: input.clock,
  })
  await new UsersRepository(database).create({ id: USER })
  await new WalletsRepository(database).create({ id: WALLET, userId: USER, status: "initializing" })
  await new WalletsRepository(database).compareAndSwap({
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
    status: "active",
  })
  const authenticator = createTestAuthenticator(RP_ID)
  const registrationChallenge = await challenges.issue({ userId: USER, ceremony: "registration" })
  const registration = await new RegistrationVerifier({ challenges, rpConfig }).verify({
    userId: USER,
    challengeId: registrationChallenge.id,
    response: authenticator.registrationResponse({
      challenge: registrationChallenge.challenge,
      origin: ORIGIN,
    }),
  })
  await new WebAuthnCredentialsRepository(database).create({
    id: OLD_CREDENTIAL,
    userId: USER,
    webAuthnCredentialId: registration.credential.webAuthnCredentialId,
    publicKeyCose: registration.credential.publicKey,
    signCount: registration.credential.signCount,
    signCountReliability: "unknown",
    transports: ["internal"],
    backupEligible: registration.credential.deviceType === "multiDevice",
    backupState: registration.credential.credentialBackedUp,
    userVerifiedRequired: true,
    clientObservedPrfEnabled: true,
    prfSelfTestPassed: true,
    rpId: RP_ID,
    originAllowlistVersion: 1,
  })
  await new WebAuthnCredentialsRepository(database).create({
    id: NEW_CREDENTIAL,
    userId: USER,
    webAuthnCredentialId: `raw-${NEW_CREDENTIAL}`,
    publicKeyCose: Uint8Array.from([1, 2, 3]),
    signCount: 0,
    signCountReliability: "unknown",
    transports: ["internal"],
    backupEligible: true,
    backupState: true,
    userVerifiedRequired: true,
    clientObservedPrfEnabled: true,
    prfSelfTestPassed: true,
    rpId: RP_ID,
    originAllowlistVersion: 1,
  })
  const assertionChallenge = await challenges.issue({ userId: USER, ceremony: "authentication" })
  return {
    recentAssertion: () => ({
      challengeId: assertionChallenge.id,
      credentialId: OLD_CREDENTIAL,
      assertionResponse: authenticator.assertionResponse({
        challenge: assertionChallenge.challenge,
        origin: ORIGIN,
        signCount: 1,
      }),
    }),
  }
}

export function recoveryWrapping(walletVersion: number) {
  return {
    recoveryKeyId: "recovery_wave1",
    recoveryMethodType: "random_code",
    walletVersion,
    dekId: DEK,
    kdfAlg: "HKDF-SHA256",
    kdfSalt: HASH,
    kdfInfo: "wallet-recovery:v1:wave1",
    wrappingAlg: "AES-GCM-256",
    wrappingVersion: WrappingVersionSchema.parse(1),
    wrappedDEK: CIPHERTEXT,
    wrappedDEKNonce: NONCE,
    wrappedDEKAad: HASH,
  } as const
}

export function fakeRecentAssertion(credentialId: typeof OLD_CREDENTIAL) {
  return {
    challengeId: "challenge_fake_pairing",
    credentialId,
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
  } as const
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

export function rotatedRecoveryWrapping() {
  const walletVersion = 3
  const kdfInfo = "wallet-recovery:v1:wave1"
  const kdfSalt = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8")))
  const kdfSaltHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfSalt, "base64url")))
  return {
    recoveryKeyId: "recovery_wave1",
    recoveryMethodType: "random_code",
    walletVersion,
    dekId: DEK,
    kdfAlg: "HKDF-SHA256",
    kdfSalt,
    kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: CIPHERTEXT,
    wrappedDEKNonce: NONCE,
    wrappedDEKAad: encodeBytesToBase64Url(
      createRecoveryWrappingAad({
        purpose: "wallet-recovery-dek-wrap",
        rp_id: RP_ID,
        user_id: USER,
        wallet_id: WALLET,
        recovery_key_id: "recovery_wave1",
        recovery_method_type: "random_code",
        wallet_version: walletVersion,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_salt_hash: kdfSaltHash,
        kdf_info_hash: kdfInfoHash,
        dek_id: DEK,
      }).hash,
    ),
  } as const
}
