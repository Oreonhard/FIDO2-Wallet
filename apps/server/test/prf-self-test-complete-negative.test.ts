import { describe, expect, it } from "vitest"
import { CredentialIdSchema } from "../../../packages/protocol/src/ids.ts"
import {
  completePayload,
  prfInputFor,
  registeredWalletFixture,
  selfTestOptions,
  verifySelfTestWithOptions,
} from "./helpers/prf-self-test-complete-fixture.ts"
import { issueBearer, ORIGIN } from "./helpers/wallet-init-registration-fixture.ts"

describe("prf-self-test-complete negative", () => {
  it("Given an initializing wallet without self-test When complete is requested Then HTTP 403 rejects it", async () => {
    const fixture = await registeredWalletFixture()
    try {
      const options = await selfTestOptions(fixture)

      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/complete`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload: completePayload({
          walletId: fixture.walletId,
          credentialId: fixture.credentialId,
          prfInput: prfInputFor(options, fixture.credentialId),
        }),
      })

      expect(response.statusCode).toBe(403)
      expect(response.json()).toMatchObject({ error: { code: "prf_self_test_required" } })
    } finally {
      await fixture.app.close()
    }
  })

  it("Given another user's wallet When self-test options are requested Then HTTP 404 hides ownership", async () => {
    const fixture = await registeredWalletFixture()
    try {
      const bobToken = await issueBearer(fixture.app, "user_bob")

      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/prf-self-test/options`,
        headers: { authorization: `Bearer ${bobToken}` },
        payload: {},
      })

      expect(response.statusCode).toBe(404)
      expect(response.json()).toMatchObject({ error: { code: "wallet_not_found" } })
    } finally {
      await fixture.app.close()
    }
  })

  it("Given a consumed self-test challenge When verify is replayed Then HTTP 409 rejects it", async () => {
    const fixture = await registeredWalletFixture()
    try {
      const options = await selfTestOptions(fixture)
      const payload = {
        credentialId: fixture.credentialId,
        assertionResponse: fixture.authenticator.assertionResponse({
          challenge: options.challenge,
          origin: ORIGIN,
          signCount: 1,
        }),
      }
      await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/prf-self-test/verify`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload,
      })

      const replay = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/prf-self-test/verify`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload,
      })

      expect(replay.statusCode).toBe(409)
      expect(replay.json()).toMatchObject({ error: { code: "challenge_reused" } })
    } finally {
      await fixture.app.close()
    }
  })

  it("Given a credential outside the options map When self-test verify is requested Then HTTP 400 rejects mismatch", async () => {
    const fixture = await registeredWalletFixture()
    try {
      const options = await selfTestOptions(fixture)

      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/prf-self-test/verify`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload: {
          credentialId: CredentialIdSchema.parse("cred_not_in_map"),
          assertionResponse: fixture.authenticator.assertionResponse({
            challenge: options.challenge,
            origin: ORIGIN,
            signCount: 1,
          }),
        },
      })

      expect(response.statusCode).toBe(400)
      expect(response.json()).toMatchObject({ error: { code: "credential_map_mismatch" } })
    } finally {
      await fixture.app.close()
    }
  })

  it("Given PRF output bytes in self-test verify When requested Then HTTP 400 rejects without reflection", async () => {
    const fixture = await registeredWalletFixture()
    try {
      const options = await selfTestOptions(fixture)

      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/prf-self-test/verify`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload: {
          credentialId: fixture.credentialId,
          assertionResponse: {
            ...fixture.authenticator.assertionResponse({
              challenge: options.challenge,
              origin: ORIGIN,
              signCount: 1,
            }),
            clientExtensionResults: { prf: { results: { first: "PRF_OUTPUT_SENTINEL" } } },
          },
        },
      })

      expect(response.statusCode).toBe(400)
      expect(JSON.stringify(response.json())).not.toContain("PRF_OUTPUT_SENTINEL")
    } finally {
      await fixture.app.close()
    }
  })

  it.each([
    "prfOutput",
    "walletDEK",
    "KEK",
    "rawDEK",
    "recoverySecret",
  ])("Given forbidden server secret key %s When completion is requested Then HTTP 400 rejects without reflection", async (secretKey) => {
    const fixture = await registeredWalletFixture()
    try {
      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/complete`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload: { [secretKey]: "SERVER_SECRET_SENTINEL" },
      })

      expect(response.statusCode).toBe(400)
      expect(response.json()).toMatchObject({ error: { code: "forbidden_server_secret" } })
      expect(JSON.stringify(response.json())).not.toContain("SERVER_SECRET_SENTINEL")
    } finally {
      await fixture.app.close()
    }
  })

  it("Given a completed self-test and wrong wallet AAD hash When complete is requested Then HTTP 400 rejects it", async () => {
    const fixture = await registeredWalletFixture()
    try {
      const options = await selfTestOptions(fixture)
      await verifySelfTestWithOptions(fixture, options)
      const payload = {
        ...completePayload({
          walletId: fixture.walletId,
          credentialId: fixture.credentialId,
          prfInput: prfInputFor(options, fixture.credentialId),
        }),
        encryptedBlobAad: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }

      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/complete`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload,
      })

      expect(response.statusCode).toBe(400)
      expect(response.json()).toMatchObject({ error: { code: "invalid_aad_hash" } })
    } finally {
      await fixture.app.close()
    }
  })

  it("Given an active wallet When completion is repeated Then HTTP 409 rejects duplicate completion", async () => {
    const fixture = await registeredWalletFixture()
    try {
      const options = await selfTestOptions(fixture)
      await verifySelfTestWithOptions(fixture, options)
      const payload = completePayload({
        walletId: fixture.walletId,
        credentialId: fixture.credentialId,
        prfInput: prfInputFor(options, fixture.credentialId),
      })
      const first = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/complete`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload,
      })

      const second = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/complete`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload,
      })

      expect(first.statusCode).toBe(200)
      expect(second.statusCode).toBe(409)
      expect(second.json()).toMatchObject({ error: { code: "wallet_already_completed" } })
    } finally {
      await fixture.app.close()
    }
  })
})
