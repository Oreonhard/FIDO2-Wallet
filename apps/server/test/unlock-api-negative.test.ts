import { describe, expect, it } from "vitest"
import { CredentialIdSchema } from "../../../packages/protocol/src/ids.ts"
import {
  completedWalletFixture,
  forbiddenUnlockMaterialPattern,
  UnlockVerifyResponseSchema,
} from "./helpers/create-unlock-fixture.ts"
import { issueBearer, ORIGIN } from "./helpers/wallet-init-registration-fixture.ts"

describe("wallet unlock API negative boundaries", () => {
  it("Given an active wallet When unlock options are requested Then no blob, wrapping, or secret material is returned", async () => {
    const fixture = await completedWalletFixture()
    try {
      const options = await fixture.options()
      const serialized = JSON.stringify(options)

      expect(options.allowCredentials).toHaveLength(1)
      expect(options.prfInputsByCredential[fixture.credentialId]?.first).toBeTypeOf("string")
      expect(serialized).not.toMatch(forbiddenUnlockMaterialPattern())
    } finally {
      await fixture.app.close()
    }
  })

  it("Given a wrong credential mapping When unlock verify is requested Then the server rejects before returning wallet material", async () => {
    const fixture = await completedWalletFixture()
    try {
      const options = await fixture.options()
      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/unlock/verify`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload: {
          credentialId: CredentialIdSchema.parse("cred_not_in_map"),
          assertionResponse: fixture.authenticator.assertionResponse({
            challenge: options.challenge,
            origin: ORIGIN,
            signCount: 2,
          }),
        },
      })

      expect(response.statusCode).toBe(400)
      expect(response.json()).toMatchObject({ error: { code: "credential_map_mismatch" } })
      expect(response.body).not.toMatch(/encryptedWalletBlob|wrappedDEK/iu)
    } finally {
      await fixture.app.close()
    }
  })

  it("Given revoked and unselftested credentials When unlock options are requested Then only active self-tested wrappings are allowed", async () => {
    const fixture = await completedWalletFixture()
    try {
      await fixture.revokeCredential()

      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/unlock/options`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload: {},
      })

      expect(response.statusCode).toBe(409)
      expect(response.json()).toMatchObject({ error: { code: "no_eligible_credentials" } })
      expect(response.body).not.toMatch(/encryptedWalletBlob|wrappedDEK/iu)
    } finally {
      await fixture.app.close()
    }
  })

  it("Given an invalid assertion When unlock verify is requested Then it fails closed without wallet material", async () => {
    const fixture = await completedWalletFixture()
    try {
      const options = await fixture.options()
      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/unlock/verify`,
        headers: { authorization: `Bearer ${fixture.token}` },
        payload: {
          credentialId: fixture.credentialId,
          assertionResponse: fixture.authenticator.assertionResponse({
            challenge: options.challenge,
            origin: "https://evil.example.test",
            signCount: 2,
          }),
        },
      })

      expect(response.statusCode).toBe(400)
      expect(response.json()).toMatchObject({ error: { code: "assertion_invalid" } })
      expect(response.body).not.toMatch(/encryptedWalletBlob|wrappedDEK/iu)
    } finally {
      await fixture.app.close()
    }
  })

  it("Given a verified unlock assertion When replayed Then the replay is rejected without wallet material", async () => {
    const fixture = await completedWalletFixture()
    try {
      const options = await fixture.options()
      const first = await fixture.verify({ challenge: options.challenge, signCount: 2 })
      const replay = await fixture.verify({ challenge: options.challenge, signCount: 3 })

      expect(first.statusCode).toBe(200)
      expect(UnlockVerifyResponseSchema.parse(first.body).encryptedWalletBlob).toBeTypeOf("string")
      expect(replay.statusCode).toBe(409)
      expect(replay.body).toMatchObject({ error: { code: "challenge_reused" } })
      expect(JSON.stringify(replay.body)).not.toMatch(/encryptedWalletBlob|wrappedDEK/iu)
    } finally {
      await fixture.app.close()
    }
  })

  it("Given a sign-count clone assertion When unlock verify runs Then material is not returned", async () => {
    const fixture = await completedWalletFixture()
    try {
      const options = await fixture.options()
      const response = await fixture.verify({ challenge: options.challenge, signCount: 1 })

      expect(response.statusCode).toBe(400)
      expect(response.body).toMatchObject({ error: { code: "sign_count_clone_suspected" } })
      expect(JSON.stringify(response.body)).not.toMatch(/encryptedWalletBlob|wrappedDEK/iu)
    } finally {
      await fixture.app.close()
    }
  })

  it("Given lower and current active wrappings When unlock options are requested Then only current wallet version material is selected", async () => {
    const fixture = await completedWalletFixture()
    try {
      const lowerCredentialId = await fixture.addLowerVersionWrapping()

      const options = await fixture.options()

      expect(options.allowCredentials.map((credential) => credential.id)).toEqual([
        fixture.credentialId,
      ])
      expect(options.prfInputsByCredential[lowerCredentialId]).toBeUndefined()
    } finally {
      await fixture.app.close()
    }
  })

  it("Given another user owns the token When unlock options are requested Then ownership is hidden", async () => {
    const fixture = await completedWalletFixture()
    try {
      const bobToken = await issueBearer(fixture.app, "user_bob")
      const response = await fixture.app.inject({
        method: "POST",
        url: `/v1/wallets/${fixture.walletId}/unlock/options`,
        headers: { authorization: `Bearer ${bobToken}` },
        payload: {},
      })

      expect(response.statusCode).toBe(404)
      expect(response.json()).toMatchObject({ error: { code: "wallet_not_found" } })
    } finally {
      await fixture.app.close()
    }
  })
})
