import { describe, expect, it } from "vitest"
import {
  RegistrationVerifyResponseSchema,
  UnlockOptionsResponseSchema,
  UnlockVerifyResponseSchema,
  WalletCompleteResponseSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import {
  completePayload,
  prfInputFor,
  selfTestOptions,
  verifySelfTestWithOptions,
} from "../helpers/prf-self-test-complete-fixture.ts"
import {
  createTodo7TestApp,
  initWallet,
  issueBearer,
  ORIGIN,
} from "../helpers/wallet-init-registration-fixture.ts"
import { createDeterministicAuthenticator } from "./fixtures/create-unlock/deterministic-webauthn.ts"

const FORBIDDEN_OPTIONS_PATTERN =
  /encryptedWalletBlob|wrappedDEK|walletDEK|rawDEK|KEK|plaintext|prfOutput|secret/iu

describe("create-unlock e2e", () => {
  it("Given a deterministic fake WebAuthn credential When create and unlock run Then material appears only after verified assertion", async () => {
    const { app } = createTodo7TestApp()
    try {
      const token = await issueBearer(app, "user_alice")
      const initialized = await initWallet(app, token, "iPhone 16 Pro")
      const authenticator = createDeterministicAuthenticator()
      const registration = await app.inject({
        method: "POST",
        url: "/v1/webauthn/registration/verify",
        headers: { authorization: `Bearer ${token}` },
        payload: {
          walletId: initialized.walletId,
          deviceName: "iPhone 16 Pro",
          registrationResponse: authenticator.registrationResponse({
            challenge: initialized.registrationOptions.challenge,
          }),
          clientObservedPrfEnabled: true,
        },
      })
      const registered = RegistrationVerifyResponseSchema.parse(registration.json())
      const selfTest = await selfTestOptions({
        app,
        token,
        walletId: initialized.walletId,
        credentialId: registered.credentialId,
        authenticator,
      })
      await verifySelfTestWithOptions(
        {
          app,
          token,
          walletId: initialized.walletId,
          credentialId: registered.credentialId,
          authenticator,
        },
        selfTest,
      )
      const complete = await app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/complete`,
        headers: { authorization: `Bearer ${token}` },
        payload: completePayload({
          walletId: initialized.walletId,
          credentialId: registered.credentialId,
          prfInput: prfInputFor(selfTest, registered.credentialId),
        }),
      })
      const completed = WalletCompleteResponseSchema.parse(complete.json())

      const optionsResponse = await app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/unlock/options`,
        headers: { authorization: `Bearer ${token}` },
        payload: {},
      })
      const options = UnlockOptionsResponseSchema.parse(optionsResponse.json())
      const verify = await app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/unlock/verify`,
        headers: { authorization: `Bearer ${token}` },
        payload: {
          credentialId: registered.credentialId,
          assertionResponse: authenticator.assertionResponse({
            challenge: options.challenge,
            origin: ORIGIN,
            signCount: 2,
          }),
        },
      })
      const verified = UnlockVerifyResponseSchema.parse(verify.json())

      expect(registration.statusCode).toBe(200)
      expect(complete.statusCode).toBe(200)
      expect(optionsResponse.statusCode).toBe(200)
      expect(JSON.stringify(options)).not.toMatch(FORBIDDEN_OPTIONS_PATTERN)
      expect(verify.statusCode).toBe(200)
      expect(verified.walletVersion).toBe(completed.walletVersion)
      expect(verified.encryptedWalletBlob).toBe(
        completePayload({
          walletId: initialized.walletId,
          credentialId: registered.credentialId,
          prfInput: prfInputFor(selfTest, registered.credentialId),
        }).encryptedWalletBlob,
      )
      expect(verified.keyWrapping.credentialId).toBe(registered.credentialId)
      expect(verified.keyWrapping.wrappedDEK).toBeTypeOf("string")
    } finally {
      await app.close()
    }
  })
})
