import type { Kysely } from "kysely"
import type { Database } from "../../src/db/schema.ts"
import { PostgresWebAuthnChallengesRepository } from "../../src/repositories/postgres-webauthn-challenges-repository.ts"
import { UsersRepository } from "../../src/repositories/users-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../../src/repositories/webauthn-credentials-repository.ts"
import { ChallengeService } from "../../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import type { FakeClock } from "./fake-clock.ts"
import {
  CIPHERTEXT,
  DEK,
  HASH,
  NEW_CREDENTIAL,
  NONCE,
  OLD_CREDENTIAL,
  ORIGIN,
  RP_ID,
  USER,
  WALLET,
} from "./phase-05-wave1-constants.ts"
import { createTestAuthenticator } from "./webauthn-fixture.ts"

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
