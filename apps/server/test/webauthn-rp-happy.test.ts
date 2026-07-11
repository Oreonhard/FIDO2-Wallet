import { describe, expect, it } from "vitest"
import { UserIdSchema } from "../../../packages/protocol/src/ids.ts"
import { InMemoryWebAuthnChallengesRepository } from "../src/repositories/webauthn-challenges-repository.ts"
import { AssertionVerifier } from "../src/webauthn/assertion-verifier.ts"
import { ChallengeService } from "../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../src/webauthn/rp-config.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

describe("webauthn-rp-happy", () => {
  it("Given an allowlisted RP and a fresh challenge When registration is verified Then credential material and untrusted PRF metadata are separated", async () => {
    // Given
    const clock = new FakeClock(1_000)
    const challenges = new ChallengeService({
      repository: new InMemoryWebAuthnChallengesRepository(),
      clock,
    })
    const verifier = new RegistrationVerifier({
      challenges,
      rpConfig: createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] }),
    })
    const userId = UserIdSchema.parse("user_alice")
    const issued = await challenges.issue({ userId, ceremony: "registration" })
    const authenticator = createTestAuthenticator(RP_ID)

    // When
    const result = await verifier.verify({
      userId,
      challengeId: issued.id,
      response: authenticator.registrationResponse({
        challenge: issued.challenge,
        origin: ORIGIN,
        clientExtensionResults: { prf: { enabled: true } },
      }),
    })

    // Then
    expect(result).toMatchObject({
      verified: true,
      credential: {
        webAuthnCredentialId: authenticator.credentialId,
        signCount: 0,
      },
      clientObservedPrfEnabled: true,
      prfCapability: "client_observed_enabled_unverified_by_server",
      prfSelfTestRequired: true,
      prfUsableForWallet: false,
    })
    expect(result.credential.publicKey.byteLength).toBeGreaterThan(0)
  })

  it("Given a registered credential and a fresh challenge When a UV assertion is verified Then its sign count advances", async () => {
    // Given
    const clock = new FakeClock(1_000)
    const challenges = new ChallengeService({
      repository: new InMemoryWebAuthnChallengesRepository(),
      clock,
    })
    const rpConfig = createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] })
    const registrationVerifier = new RegistrationVerifier({ challenges, rpConfig })
    const assertionVerifier = new AssertionVerifier({ challenges, rpConfig })
    const userId = UserIdSchema.parse("user_alice")
    const authenticator = createTestAuthenticator(RP_ID)
    const registrationChallenge = await challenges.issue({ userId, ceremony: "registration" })
    const registration = await registrationVerifier.verify({
      userId,
      challengeId: registrationChallenge.id,
      response: authenticator.registrationResponse({
        challenge: registrationChallenge.challenge,
        origin: ORIGIN,
      }),
    })
    const assertionChallenge = await challenges.issue({ userId, ceremony: "authentication" })

    // When
    const result = await assertionVerifier.verify({
      userId,
      challengeId: assertionChallenge.id,
      credential: registration.credential,
      response: authenticator.assertionResponse({
        challenge: assertionChallenge.challenge,
        origin: ORIGIN,
        signCount: 1,
      }),
    })

    // Then
    expect(result).toEqual({
      verified: true,
      userVerified: true,
      nextSignCount: 1,
      signCountPolicy: "advanced",
    })
  })
})
