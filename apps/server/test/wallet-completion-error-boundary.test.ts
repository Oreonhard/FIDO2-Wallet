import { describe, expect, it } from "vitest"
import { RegistrationVerifyResponseSchema } from "../../../packages/protocol/src/schemas.ts"
import {
  completePayload,
  prfInputFor,
  selfTestOptions,
  verifySelfTestWithOptions,
} from "./helpers/prf-self-test-complete-fixture.ts"
import {
  createObservedTodo8CompletionApp,
  InjectedTodo8CompleteError,
  TODO8_RAW_ERROR_LEAK_PATTERN,
  todo8CompletionSnapshot,
} from "./helpers/wallet-completion-in-memory-observer.ts"
import {
  initWallet,
  ORIGIN,
  RP_ID,
  validRegistrationPayload,
} from "./helpers/wallet-init-registration-fixture.ts"
import { createTestAuthenticator } from "./helpers/webauthn-fixture.ts"

const GENERIC_500_CONTRACT = {
  error: { code: "internal_server_error", message: "Internal server error" },
} as const

describe("wallet completion unexpected error boundary", () => {
  it("Given a self-test-passed wallet When complete persistence throws P0001 Then HTTP 500 is sanitized and state remains retryable", async () => {
    // Given
    const observed = await createObservedTodo8CompletionApp()
    const initialized = await initWallet(observed.app, observed.token, "iPhone 16 Pro")
    const authenticator = createTestAuthenticator(RP_ID)
    const registration = await observed.app.inject({
      method: "POST",
      url: "/v1/webauthn/registration/verify",
      headers: { authorization: `Bearer ${observed.token}` },
      payload: {
        ...validRegistrationPayload({
          walletId: initialized.walletId,
          challenge: initialized.registrationOptions.challenge,
          deviceName: "iPhone 16 Pro",
        }),
        registrationResponse: authenticator.registrationResponse({
          challenge: initialized.registrationOptions.challenge,
          origin: ORIGIN,
          clientExtensionResults: { prf: { enabled: true } },
        }),
      },
    })
    const registered = RegistrationVerifyResponseSchema.parse(registration.json())
    const wallet = {
      app: observed.app,
      token: observed.token,
      walletId: initialized.walletId,
      credentialId: registered.credentialId,
      authenticator,
    }
    const options = await selfTestOptions(wallet)
    await verifySelfTestWithOptions(wallet, options)
    const payload = completePayload({
      walletId: initialized.walletId,
      credentialId: registered.credentialId,
      prfInput: prfInputFor(options, registered.credentialId),
    })
    const before = await todo8CompletionSnapshot({
      observed,
      walletId: initialized.walletId,
      credentialId: registered.credentialId,
      challenge: options.challenge,
    })
    observed.completionStore.failNextCompleteWith(new InjectedTodo8CompleteError())

    try {
      // When
      const failed = await observed.app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/complete`,
        headers: { authorization: `Bearer ${observed.token}` },
        payload,
      })

      // Then
      expect(failed.statusCode).toBe(500)
      expect(failed.json()).toEqual(GENERIC_500_CONTRACT)
      expect(failed.body).not.toMatch(TODO8_RAW_ERROR_LEAK_PATTERN)
      await expect(
        todo8CompletionSnapshot({
          observed,
          walletId: initialized.walletId,
          credentialId: registered.credentialId,
          challenge: options.challenge,
        }),
      ).resolves.toEqual(before)

      observed.completionStore.clearCompleteFailure()
      const recovered = await observed.app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/complete`,
        headers: { authorization: `Bearer ${observed.token}` },
        payload,
      })
      expect(recovered.statusCode).toBe(200)

      const duplicate = await observed.app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/complete`,
        headers: { authorization: `Bearer ${observed.token}` },
        payload,
      })
      expect(duplicate.statusCode).toBe(409)
      expect(duplicate.json()).toMatchObject({ error: { code: "wallet_already_completed" } })
    } finally {
      await observed.app.close()
    }
  })
})
