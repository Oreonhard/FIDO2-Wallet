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

async function registeredFixture() {
  const clock = new FakeClock(1_000)
  const challenges = new ChallengeService({
    repository: new InMemoryWebAuthnChallengesRepository(),
    clock,
  })
  const rpConfig = createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] })
  const userId = UserIdSchema.parse("user_alice")
  const authenticator = createTestAuthenticator(RP_ID)
  const registrationChallenge = await challenges.issue({ userId, ceremony: "registration" })
  const registration = await new RegistrationVerifier({ challenges, rpConfig }).verify({
    userId,
    challengeId: registrationChallenge.id,
    response: authenticator.registrationResponse({
      challenge: registrationChallenge.challenge,
      origin: ORIGIN,
    }),
  })
  return {
    challenges,
    verifier: new AssertionVerifier({ challenges, rpConfig }),
    userId,
    authenticator,
    credential: registration.credential,
  }
}

describe("webauthn-rp-negative assertion boundaries", () => {
  it("Given PRF result bytes in an assertion When input is parsed Then they are rejected without secret reflection", async () => {
    // Given
    const fixture = await registeredFixture()
    const issued = await fixture.challenges.issue({
      userId: fixture.userId,
      ceremony: "authentication",
    })
    const response = fixture.authenticator.assertionResponse({
      challenge: issued.challenge,
      origin: ORIGIN,
      signCount: 1,
      clientExtensionResults: { prf: { results: { first: "PRF_ASSERTION_SENTINEL" } } },
    })

    // When
    const verification = fixture.verifier.verify({
      userId: fixture.userId,
      challengeId: issued.id,
      credential: fixture.credential,
      response,
    })

    // Then
    await expect(verification).rejects.toMatchObject({ code: "assertion_response_invalid" })
    await expect(verification).rejects.not.toThrow(/PRF_ASSERTION_SENTINEL/u)
  })

  it("Given an assertion without user verification When it is verified Then the RP rejects it", async () => {
    // Given
    const fixture = await registeredFixture()
    const issued = await fixture.challenges.issue({
      userId: fixture.userId,
      ceremony: "authentication",
    })

    // When
    const verification = fixture.verifier.verify({
      userId: fixture.userId,
      challengeId: issued.id,
      credential: fixture.credential,
      response: fixture.authenticator.assertionResponse({
        challenge: issued.challenge,
        origin: ORIGIN,
        signCount: 1,
        userVerified: false,
      }),
    })

    // Then
    await expect(verification).rejects.toMatchObject({ code: "assertion_invalid" })
  })

  it("Given a single-device stored counter equal to the signed assertion counter When verified Then clone policy rejects it", async () => {
    // Given
    const fixture = await registeredFixture()
    const issued = await fixture.challenges.issue({
      userId: fixture.userId,
      ceremony: "authentication",
    })
    const credential = { ...fixture.credential, signCount: 1 }

    // When
    const verification = fixture.verifier.verify({
      userId: fixture.userId,
      challengeId: issued.id,
      credential,
      response: fixture.authenticator.assertionResponse({
        challenge: issued.challenge,
        origin: ORIGIN,
        signCount: 1,
      }),
    })

    // Then
    await expect(verification).rejects.toMatchObject({ code: "sign_count_clone_suspected" })
  })

  it("Given a wildcard RP ID When configuration is parsed Then exact allowlist validation rejects it", () => {
    // Given
    const input = { rpName: "PRF Wallet", rpIds: ["*.example.test"], origins: [ORIGIN] }

    // When
    const parse = () => createRpConfig(input)

    // Then
    expect(parse).toThrow()
  })
})
