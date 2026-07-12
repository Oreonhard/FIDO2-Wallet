import type { FastifyInstance } from "fastify"
import type { WalletId } from "../../../../packages/protocol/src/ids.ts"
import {
  prfInputFor,
  selfTestOptions,
  verifySelfTestWithOptions,
} from "./prf-self-test-complete-fixture.ts"
import { createObservedRecoveryApp } from "./recovery-harness-app.ts"
import {
  localRecoveryUnwrapWithWrongKey,
  recoveryWrappingPayload,
} from "./recovery-harness-payloads.ts"
import { initWallet, issueBearer, RP_ID } from "./wallet-init-registration-fixture.ts"
import { createTestAuthenticator, type TestAuthenticator } from "./webauthn-fixture.ts"

const USER_ID = "user_alice"

export type RecoveryHarness = {
  readonly app: FastifyInstance
  readonly token: string
  readonly walletId: WalletId
  readonly credentialId: string
  readonly storeRecoveryWrapping: (payload: unknown) => Promise<{
    readonly statusCode: number
    json(): unknown
  }>
  readonly optionsResponse: () => Promise<{ readonly statusCode: number; json(): unknown }>
  readonly persistedRecoveryJson: () => string
  readonly newPasskey: () => TestAuthenticator
  readonly completeRecovery: (input: {
    readonly registrationChallenge: string
    readonly newPasskey: TestAuthenticator
  }) => Promise<{ readonly statusCode: number; json(): unknown }>
  readonly unlockWithNewPasskey: (
    passkey: TestAuthenticator,
    credentialId: string,
  ) => Promise<{ readonly statusCode: number; json(): unknown }>
  readonly localRecoveryUnwrapWithWrongKey: () => Promise<void>
  readonly completeCalls: () => number
}

export async function createRecoveryTestHarness(): Promise<RecoveryHarness> {
  const observed = createObservedRecoveryApp()
  const token = await issueBearer(observed.app, USER_ID)
  const initialized = await initWallet(observed.app, token, "iPhone 16 Pro")
  const authenticator = createTestAuthenticator(RP_ID)
  const registered = await observed.register(
    initialized.walletId,
    initialized.registrationOptions.challenge,
    token,
    authenticator,
  )
  const selfTest = await selfTestOptions({
    app: observed.app,
    token,
    walletId: initialized.walletId,
    credentialId: registered.credentialId,
    authenticator,
  })
  await verifySelfTestWithOptions(
    {
      app: observed.app,
      token,
      walletId: initialized.walletId,
      credentialId: registered.credentialId,
      authenticator,
    },
    selfTest,
  )
  await observed.completeInitial(
    token,
    initialized.walletId,
    registered.credentialId,
    prfInputFor(selfTest, registered.credentialId),
  )
  return {
    app: observed.app,
    token,
    walletId: initialized.walletId,
    credentialId: registered.credentialId,
    storeRecoveryWrapping: (payload) =>
      observed.storeUnknownRecoveryPayload(token, initialized.walletId, payload),
    optionsResponse: () => observed.optionsResponse(token, initialized.walletId),
    persistedRecoveryJson: () => observed.recoveryStore.persistedRecoveryJson(),
    newPasskey: () => createTestAuthenticator(RP_ID),
    completeRecovery: (input) => observed.completeRecovery(token, initialized.walletId, input),
    unlockWithNewPasskey: (passkey, credentialId) =>
      observed.unlockWithNewPasskey(token, initialized.walletId, passkey, credentialId),
    localRecoveryUnwrapWithWrongKey,
    completeCalls: () => observed.completeCalls,
  }
}

export { recoveryWrappingPayload }
