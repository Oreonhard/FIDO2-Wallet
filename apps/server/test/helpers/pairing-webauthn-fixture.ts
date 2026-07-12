import type { CredentialId, UserId } from "../../../../packages/protocol/src/ids.ts"
import type { InMemoryWebAuthnChallengesRepository } from "../../src/repositories/webauthn-challenges-repository.ts"
import type { InMemoryWalletRegistrationCredentialsRepository } from "../../src/wallet-registration/in-memory.ts"
import { ChallengeService } from "../../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import type { FakeClock } from "./fake-clock.ts"
import { createTestAuthenticator } from "./webauthn-fixture.ts"

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

export const pairingRpConfig = () =>
  createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] })

export async function seedPairingCredentials(input: {
  readonly userId: UserId
  readonly oldCredentialId: CredentialId
  readonly newCredentialId: CredentialId
  readonly credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly challengeRepository: InMemoryWebAuthnChallengesRepository
  readonly clock: FakeClock
}): Promise<{
  readonly recentAssertion: () => {
    readonly challengeId: string
    readonly credentialId: CredentialId
    readonly assertionResponse: unknown
  }
}> {
  const challenges = new ChallengeService({
    repository: input.challengeRepository,
    clock: input.clock,
  })
  const rpConfig = pairingRpConfig()
  const authenticator = createTestAuthenticator(RP_ID)
  const registrationChallenge = await challenges.issue({
    userId: input.userId,
    ceremony: "registration",
  })
  const registration = await new RegistrationVerifier({ challenges, rpConfig }).verify({
    userId: input.userId,
    challengeId: registrationChallenge.id,
    response: authenticator.registrationResponse({
      challenge: registrationChallenge.challenge,
      origin: ORIGIN,
    }),
  })
  await input.credentials.create({
    id: input.oldCredentialId,
    userId: input.userId,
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
  await input.credentials.create({
    id: input.newCredentialId,
    userId: input.userId,
    webAuthnCredentialId: `raw-${input.newCredentialId}`,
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
  const assertionChallenge = await challenges.issue({
    userId: input.userId,
    ceremony: "authentication",
  })
  return {
    recentAssertion: () => ({
      challengeId: assertionChallenge.id,
      credentialId: input.oldCredentialId,
      assertionResponse: authenticator.assertionResponse({
        challenge: assertionChallenge.challenge,
        origin: ORIGIN,
        signCount: 1,
      }),
    }),
  }
}
