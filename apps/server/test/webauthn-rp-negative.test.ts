import { describe, expect, it } from "vitest"
import { UserIdSchema } from "../../../packages/protocol/src/ids.ts"
import { InMemoryWebAuthnChallengesRepository } from "../src/repositories/webauthn-challenges-repository.ts"
import { AssertionVerifier, evaluateSignCount } from "../src/webauthn/assertion-verifier.ts"
import { ChallengeService } from "../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../src/webauthn/rp-config.ts"
import { FakeClock } from "./helpers/fake-clock.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

function verifierFixture() {
  const clock = new FakeClock(1_000)
  const repository = new InMemoryWebAuthnChallengesRepository()
  const challenges = new ChallengeService({ repository, clock })
  const rpConfig = createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] })
  return {
    clock,
    repository,
    challenges,
    registrationVerifier: new RegistrationVerifier({ challenges, rpConfig }),
    assertionVerifier: new AssertionVerifier({ challenges, rpConfig }),
  }
}

describe("webauthn-rp-negative", () => {
  it("Given a consumed registration challenge When it is presented again Then replay is rejected", async () => {
    // Given
    const fixture = verifierFixture()
    const userId = UserIdSchema.parse("user_alice")
    const issued = await fixture.challenges.issue({ userId, ceremony: "registration" })
    const authenticator = createTestAuthenticator(RP_ID)
    const response = authenticator.registrationResponse({
      challenge: issued.challenge,
      origin: ORIGIN,
    })
    await fixture.registrationVerifier.verify({ userId, challengeId: issued.id, response })

    // When
    const replay = fixture.registrationVerifier.verify({
      userId,
      challengeId: issued.id,
      response,
    })

    // Then
    await expect(replay).rejects.toMatchObject({
      name: "ChallengeError",
      code: "challenge_reused",
    })
  })

  it("Given an expired challenge When verification starts Then expiration is rejected and stale state can be purged", async () => {
    // Given
    const fixture = verifierFixture()
    const userId = UserIdSchema.parse("user_alice")
    const issued = await fixture.challenges.issue({
      userId,
      ceremony: "registration",
      ttlMs: 1,
    })
    fixture.clock.advanceBy(2)
    const authenticator = createTestAuthenticator(RP_ID)

    // When
    const verification = fixture.registrationVerifier.verify({
      userId,
      challengeId: issued.id,
      response: authenticator.registrationResponse({
        challenge: issued.challenge,
        origin: ORIGIN,
      }),
    })

    // Then
    await expect(verification).rejects.toMatchObject({
      code: "challenge_expired",
    })
    await expect(fixture.challenges.purgeExpired()).resolves.toBe(1)
  })

  it("Given another user's challenge When consumed cross-user Then ownership is rejected without burning the owner's challenge", async () => {
    // Given
    const fixture = verifierFixture()
    const owner = UserIdSchema.parse("user_alice")
    const attacker = UserIdSchema.parse("user_bob")
    const issued = await fixture.challenges.issue({ userId: owner, ceremony: "registration" })

    // When
    const crossUser = fixture.challenges.consume({
      challengeId: issued.id,
      userId: attacker,
      ceremony: "registration",
    })

    // Then
    await expect(crossUser).rejects.toMatchObject({
      code: "challenge_user_mismatch",
    })
    await expect(
      fixture.challenges.consume({
        challengeId: issued.id,
        userId: owner,
        ceremony: "registration",
      }),
    ).resolves.toMatchObject({ challenge: issued.challenge })
  })

  it.each([
    {
      name: "RP ID",
      authenticatorRpId: "evil.example.test",
      origin: ORIGIN,
      userVerified: true,
    },
    {
      name: "origin",
      authenticatorRpId: RP_ID,
      origin: "https://wallet.example.test.evil",
      userVerified: true,
    },
    { name: "UV", authenticatorRpId: RP_ID, origin: ORIGIN, userVerified: false },
  ])("Given a mismatched $name When registration is verified Then the exact RP policy rejects it", async (testCase) => {
    // Given
    const fixture = verifierFixture()
    const userId = UserIdSchema.parse("user_alice")
    const issued = await fixture.challenges.issue({ userId, ceremony: "registration" })
    const authenticator = createTestAuthenticator(testCase.authenticatorRpId)

    // When
    const verification = fixture.registrationVerifier.verify({
      userId,
      challengeId: issued.id,
      response: authenticator.registrationResponse({
        challenge: issued.challenge,
        origin: testCase.origin,
        userVerified: testCase.userVerified,
      }),
    })

    // Then
    await expect(verification).rejects.toMatchObject({
      name: "WebAuthnVerificationError",
      code: "registration_invalid",
    })
  })

  it("Given client PRF result bytes When registration input is parsed Then the server rejects them without reflecting secret material", async () => {
    // Given
    const fixture = verifierFixture()
    const userId = UserIdSchema.parse("user_alice")
    const issued = await fixture.challenges.issue({ userId, ceremony: "registration" })
    const authenticator = createTestAuthenticator(RP_ID)
    const response = authenticator.registrationResponse({
      challenge: issued.challenge,
      origin: ORIGIN,
      clientExtensionResults: { prf: { results: { first: "PRF_SECRET_SENTINEL" } } },
    })

    // When
    const verification = fixture.registrationVerifier.verify({
      userId,
      challengeId: issued.id,
      response,
    })

    // Then
    await expect(verification).rejects.toMatchObject({
      code: "registration_response_invalid",
    })
    await expect(verification).rejects.not.toThrow(/PRF_SECRET_SENTINEL/u)
  })

  it("Given only clientObservedPrfEnabled metadata When registration succeeds Then it is explicitly unusable until a later self-test", async () => {
    // Given
    const fixture = verifierFixture()
    const userId = UserIdSchema.parse("user_alice")
    const issued = await fixture.challenges.issue({ userId, ceremony: "registration" })
    const authenticator = createTestAuthenticator(RP_ID)

    // When
    const result = await fixture.registrationVerifier.verify({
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
      clientObservedPrfEnabled: true,
      prfSelfTestRequired: true,
      prfUsableForWallet: false,
    })
  })

  it("Given a single-device counter that does not advance When clone policy evaluates Then it rejects the assertion", () => {
    // Given
    const input = { storedSignCount: 4, assertedSignCount: 4, deviceType: "singleDevice" } as const

    // When
    const result = evaluateSignCount(input)

    // Then
    expect(result).toEqual({ accepted: false, code: "sign_count_clone_suspected" })
  })

  it("Given a synced multi-device counter that regresses When clone policy evaluates Then it records the unreliability without a false clone rejection", () => {
    // Given
    const input = { storedSignCount: 4, assertedSignCount: 0, deviceType: "multiDevice" } as const

    // When
    const result = evaluateSignCount(input)

    // Then
    expect(result).toEqual({
      accepted: true,
      nextSignCount: 4,
      policy: "multi_device_counter_unreliable",
    })
  })
})
