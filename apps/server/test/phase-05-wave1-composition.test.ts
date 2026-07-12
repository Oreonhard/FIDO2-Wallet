import type { FastifyInstance } from "fastify"
import type { Kysely } from "kysely"
import { describe, expect, it } from "vitest"
import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../../../packages/protocol/src/ids.ts"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import type { Database } from "../src/db/schema.ts"
import { canonicalTranscriptHash, pairingTransferAad } from "../src/pairing/client-crypto.ts"
import { createPostgresPairingService } from "../src/pairing/postgres.ts"
import type { PairingJoinResponse } from "../src/pairing/schema-types.ts"
import { PostgresWebAuthnChallengesRepository } from "../src/repositories/postgres-webauthn-challenges-repository.ts"
import { UsersRepository } from "../src/repositories/users-repository.ts"
import { WalletsRepository } from "../src/repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../src/repositories/webauthn-credentials-repository.ts"
import { createServer } from "../src/server.ts"
import { createPostgresRecoveryWrappingService } from "../src/services/recovery-postgres.ts"
import { ChallengeService } from "../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../src/webauthn/rp-config.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"
import { createMigratedTestDatabase } from "./schema/postgres-test-harness.ts"

const NOW_MS = Date.parse("2030-07-10T00:00:00.000Z")
const USER = UserIdSchema.parse("user_wave1")
const WALLET = WalletIdSchema.parse("wallet_wave1")
const OLD_CREDENTIAL = CredentialIdSchema.parse("cred_wave1_old")
const NEW_CREDENTIAL = CredentialIdSchema.parse("cred_wave1_new")
const DEK = DekIdSchema.parse("dek_wave1")
const HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const NONCE = "AAAAAAAAAAAAAAAA"
const CIPHERTEXT = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
const D1_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const D2_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"

describe("phase 05 wave 1 server composition", () => {
  it("Given the default createServer composition When recovery and pairing routes are called Then feature routes are installed", async () => {
    // Given
    const clock = new FakeClock(NOW_MS)
    const auth = new InMemoryAuthSessionProvider()
    const issued = await auth.issueDevSession({ userId: USER, expiresAtMs: NOW_MS + 60_000 })
    const app = createServer({
      mode: "test",
      sessionProvider: auth,
      devSessionIssuer: auth,
      clock,
    })

    try {
      // When
      const recovery = await app.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/recovery/options`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {},
      })
      const pairing = await app.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/pairing/sessions`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          d1DeviceName: "iPhone 16 Pro",
          d1EphemeralPublicKey: D1_KEY,
          recentAssertion: fakeRecentAssertion(OLD_CREDENTIAL),
        },
      })

      // Then
      expect(recovery.statusCode).toBe(404)
      expect(recovery.json()).toMatchObject({ error: { code: "wallet_not_found" } })
      expect(pairing.statusCode).toBe(404)
      expect(pairing.json()).toMatchObject({ error: { code: "wallet_not_found" } })
    } finally {
      await app.close()
    }
  })

  it("Given PostgreSQL-backed createServer apps When recovery and pairing continue after restart Then ciphertext state persists", async () => {
    // Given
    const fixture = await createMigratedTestDatabase()
    const clock = new FakeClock(NOW_MS)
    const auth = new InMemoryAuthSessionProvider()
    const issued = await auth.issueDevSession({ userId: USER, expiresAtMs: NOW_MS + 60_000 })

    try {
      const webauthn = await seedActiveWallet({ database: fixture.database, clock })
      const first = createPostgresFeatureApp({ database: fixture.database, clock, auth })

      const storedRecovery = await first.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/recovery/wrappings`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: recoveryWrapping(2),
      })
      const createdPairing = await first.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/pairing/sessions`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          d1DeviceName: "iPhone 16 Pro",
          d1EphemeralPublicKey: D1_KEY,
          recentAssertion: webauthn.recentAssertion(),
        },
      })
      expect(createdPairing.statusCode, JSON.stringify(createdPairing.json())).toBe(201)
      const sessionId = createdPairing.json<{ readonly sessionId: string }>().sessionId
      const joined = await first.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/join`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          d2DeviceName: "iPad Pro",
          d2EphemeralPublicKey: D2_KEY,
        },
      })
      expect(joined.statusCode, JSON.stringify(joined.json())).toBe(200)
      const joinBody = joined.json<PairingJoinResponse>()
      await first.close()

      const second = createPostgresFeatureApp({ database: fixture.database, clock, auth })
      const rejoined = await second.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/join`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          d2DeviceName: "iPad Pro",
          d2EphemeralPublicKey: D2_KEY,
        },
      })
      expect(rejoined.statusCode, JSON.stringify(rejoined.json())).toBe(200)
      const rejoinedBody = rejoined.json<PairingJoinResponse>()
      const transferTranscript = {
        ...rejoinedBody.preRegistrationTranscript,
        newCredentialId: NEW_CREDENTIAL,
      }
      const transferTranscriptHash = canonicalTranscriptHash(transferTranscript)

      // When
      const recoveredOptions = await second.inject({
        method: "POST",
        url: `/v1/wallets/${WALLET}/recovery/options`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {},
      })
      const approved = await second.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/approve`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          preRegistrationTranscriptHash: joinBody.preRegistrationTranscriptHash,
          sasConfirmed: true,
        },
      })
      const transferred = await second.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/dek-transfer`,
        headers: { authorization: `Bearer ${issued.token}` },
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
      const completed = await second.inject({
        method: "POST",
        url: `/v1/pairing/${sessionId}/complete`,
        headers: { authorization: `Bearer ${issued.token}` },
        payload: {
          sessionId,
          transferTranscriptHash,
          keyWrapping: keyWrapping(),
        },
      })
      await second.close()

      const pairingWrapping = await fixture.database
        .selectFrom("wallet_key_wrappings")
        .select(["credential_id", "wrapped_dek", "wrapped_dek_aad_hash"])
        .where("credential_id", "=", NEW_CREDENTIAL)
        .executeTakeFirst()

      // Then
      expect(storedRecovery.statusCode).toBe(200)
      expect(rejoinedBody.preRegistrationTranscript).toMatchObject({
        d1DeviceName: "iPhone 16 Pro",
        d2DeviceName: "iPad Pro",
      })
      expect(recoveredOptions.statusCode).toBe(200)
      expect(approved.statusCode).toBe(200)
      expect(transferred.statusCode).toBe(200)
      expect(completed.statusCode).toBe(200)
      expect(pairingWrapping).toEqual({
        credential_id: NEW_CREDENTIAL,
        wrapped_dek: CIPHERTEXT,
        wrapped_dek_aad_hash: HASH,
      })
      expect(JSON.stringify(recoveredOptions.json())).not.toMatch(
        /walletPlaintext|walletDEK|sharedSecret|recoverySecret/iu,
      )
    } finally {
      await fixture.cleanup()
    }
  })
})

function createPostgresFeatureApp(input: {
  readonly database: Kysely<Database>
  readonly clock: FakeClock
  readonly auth: InMemoryAuthSessionProvider
}): FastifyInstance {
  const rpConfig = createRpConfig({
    rpName: "PRF Wallet",
    rpIds: ["wallet.example.test"],
    origins: ["https://wallet.example.test"],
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

async function seedActiveWallet(input: {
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
    rpIds: ["wallet.example.test"],
    origins: ["https://wallet.example.test"],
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
  const authenticator = createTestAuthenticator("wallet.example.test")
  const registrationChallenge = await challenges.issue({ userId: USER, ceremony: "registration" })
  const registration = await new RegistrationVerifier({ challenges, rpConfig }).verify({
    userId: USER,
    challengeId: registrationChallenge.id,
    response: authenticator.registrationResponse({
      challenge: registrationChallenge.challenge,
      origin: "https://wallet.example.test",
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
    rpId: "wallet.example.test",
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
    rpId: "wallet.example.test",
    originAllowlistVersion: 1,
  })
  const assertionChallenge = await challenges.issue({ userId: USER, ceremony: "authentication" })
  return {
    recentAssertion: () => ({
      challengeId: assertionChallenge.id,
      credentialId: OLD_CREDENTIAL,
      assertionResponse: authenticator.assertionResponse({
        challenge: assertionChallenge.challenge,
        origin: "https://wallet.example.test",
        signCount: 1,
      }),
    }),
  }
}

function recoveryWrapping(walletVersion: number) {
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

function fakeRecentAssertion(credentialId: typeof OLD_CREDENTIAL) {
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

function keyWrapping() {
  return {
    credentialId: NEW_CREDENTIAL,
    prfInput: HASH,
    kdfAlg: "HKDF-SHA256",
    kdfInfo: "wallet-kek:v1:pairing",
    wrappingAlg: "AES-GCM-256",
    wrappingVersion: WrappingVersionSchema.parse(1),
    wrappedDEK: CIPHERTEXT,
    wrappedDEKNonce: NONCE,
    wrappedDEKAad: HASH,
  } as const
}
