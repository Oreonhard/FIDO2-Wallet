import type { z } from "zod"
import type { RecoveryWrappingsRequestSchema } from "../../../../packages/protocol/src/future-schemas.ts"
import { CredentialIdSchema, type WalletId } from "../../../../packages/protocol/src/ids.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import { InMemoryWebAuthnChallengesRepository } from "../../src/repositories/webauthn-challenges-repository.ts"
import { createServer } from "../../src/server.ts"
import { InMemoryRecoveryStore } from "../../src/services/recovery-in-memory.ts"
import { RecoveryWrappingService } from "../../src/services/recovery-wrapping-service.ts"
import {
  InMemoryWalletCompletionStore,
  InMemoryWalletCompletionTransactionBoundary,
  type InMemoryWalletKeyWrappings,
} from "../../src/wallet-completion/in-memory.ts"
import { WalletCompletionService } from "../../src/wallet-completion/service.ts"
import {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationTransactionBoundary,
  InMemoryWalletRegistrationWalletsRepository,
} from "../../src/wallet-registration/in-memory.ts"
import { WalletRegistrationService } from "../../src/wallet-registration/service.ts"
import {
  InMemoryWalletUnlockStore,
  InMemoryWalletUnlockTransactionBoundary,
} from "../../src/wallet-unlock/in-memory.ts"
import { WalletUnlockService } from "../../src/wallet-unlock/service.ts"
import { AssertionVerifier } from "../../src/webauthn/assertion-verifier.ts"
import { ChallengeService } from "../../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import { FakeClock } from "./fake-clock.ts"
import { completePayload } from "./prf-self-test-complete-fixture.ts"
import { recoveryCompletePayload } from "./recovery-harness-payloads.ts"
import { ORIGIN, RP_ID } from "./wallet-init-registration-fixture.ts"
import type { TestAuthenticator } from "./webauthn-fixture.ts"

type RecoveryWrappingPayload = z.infer<typeof RecoveryWrappingsRequestSchema>

export function createObservedRecoveryApp() {
  const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const provider = new InMemoryAuthSessionProvider()
  const challengeRepository = new InMemoryWebAuthnChallengesRepository()
  const challenges = new ChallengeService({ repository: challengeRepository, clock })
  const wallets = new InMemoryWalletRegistrationWalletsRepository()
  const credentials = new InMemoryWalletRegistrationCredentialsRepository()
  const keyWrappings: InMemoryWalletKeyWrappings = new Map()
  const rpConfig = createRpConfig({ rpName: "PRF Wallet", rpIds: [RP_ID], origins: [ORIGIN] })
  const completionStore = new InMemoryWalletCompletionStore({ wallets, credentials, keyWrappings })
  const unlockStore = new InMemoryWalletUnlockStore({ wallets, credentials, keyWrappings })
  const recoveryStore = new InMemoryRecoveryStore({ wallets, credentials, keyWrappings })
  const registrationVerifier = new RegistrationVerifier({ challenges, rpConfig })
  const app = createServer({
    mode: "test",
    sessionProvider: provider,
    devSessionIssuer: provider,
    clock,
    walletRegistration: {
      service: new WalletRegistrationService({
        wallets,
        credentials,
        challenges,
        registrationVerifier,
        rpConfig,
        transactionBoundary: new InMemoryWalletRegistrationTransactionBoundary({
          wallets,
          credentials,
          challengeRepository,
          clock,
          rpConfig,
        }),
      }),
    },
    walletCompletion: {
      service: new WalletCompletionService({
        store: completionStore,
        challenges,
        assertionVerifier: new AssertionVerifier({ challenges, rpConfig }),
        rpConfig,
        transactionBoundary: new InMemoryWalletCompletionTransactionBoundary({
          store: completionStore,
          challengeRepository,
          clock,
          rpConfig,
        }),
      }),
    },
    walletUnlock: {
      service: new WalletUnlockService({
        store: unlockStore,
        challenges,
        assertionVerifier: new AssertionVerifier({ challenges, rpConfig }),
        rpConfig,
        transactionBoundary: new InMemoryWalletUnlockTransactionBoundary({
          store: unlockStore,
          challengeRepository,
          clock,
          rpConfig,
        }),
      }),
    },
    recovery: {
      service: new RecoveryWrappingService({
        store: recoveryStore,
        challenges,
        registrationVerifier,
        rpConfig,
      }),
    },
  })
  let completeCalls = 0
  return {
    app,
    recoveryStore,
    get completeCalls() {
      return completeCalls
    },
    register: async (
      walletId: WalletId,
      challenge: string,
      token: string,
      authenticator: TestAuthenticator,
    ) => {
      const response = await app.inject({
        method: "POST",
        url: "/v1/webauthn/registration/verify",
        headers: { authorization: `Bearer ${token}` },
        payload: {
          walletId,
          deviceName: "iPhone 16 Pro",
          registrationResponse: authenticator.registrationResponse({
            challenge,
            origin: ORIGIN,
            clientExtensionResults: { prf: { enabled: true } },
          }),
          clientObservedPrfEnabled: true,
        },
      })
      return { credentialId: CredentialIdSchema.parse(response.json().credentialId) }
    },
    completeInitial: (token: string, walletId: WalletId, credentialId: string, prfInput: string) =>
      app.inject({
        method: "POST",
        url: `/v1/wallets/${walletId}/complete`,
        headers: { authorization: `Bearer ${token}` },
        payload: completePayload({
          walletId,
          credentialId: CredentialIdSchema.parse(credentialId),
          prfInput,
        }),
      }),
    storeRecoveryWrapping: (token: string, walletId: WalletId, payload: RecoveryWrappingPayload) =>
      app.inject({
        method: "POST",
        url: `/v1/wallets/${walletId}/recovery/wrappings`,
        headers: { authorization: `Bearer ${token}` },
        payload,
      }),
    storeUnknownRecoveryPayload: (token: string, walletId: WalletId, payload: unknown) =>
      app.inject({
        method: "POST",
        url: `/v1/wallets/${walletId}/recovery/wrappings`,
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        payload: JSON.stringify(payload),
      }),
    optionsResponse: (token: string, walletId: WalletId) =>
      app.inject({
        method: "POST",
        url: `/v1/wallets/${walletId}/recovery/options`,
        headers: { authorization: `Bearer ${token}` },
        payload: {},
      }),
    completeRecovery: (
      token: string,
      walletId: WalletId,
      input: { readonly registrationChallenge: string; readonly newPasskey: TestAuthenticator },
    ) => {
      completeCalls += 1
      return app.inject({
        method: "POST",
        url: `/v1/wallets/${walletId}/recovery/complete`,
        headers: { authorization: `Bearer ${token}` },
        payload: recoveryCompletePayload(walletId, input),
      })
    },
    unlockWithNewPasskey: async (
      token: string,
      walletId: WalletId,
      passkey: TestAuthenticator,
      credentialId: string,
    ) => {
      const options = await app.inject({
        method: "POST",
        url: `/v1/wallets/${walletId}/unlock/options`,
        headers: { authorization: `Bearer ${token}` },
        payload: {},
      })
      return app.inject({
        method: "POST",
        url: `/v1/wallets/${walletId}/unlock/verify`,
        headers: { authorization: `Bearer ${token}` },
        payload: {
          credentialId,
          assertionResponse: passkey.assertionResponse({
            challenge: options.json().challenge,
            origin: ORIGIN,
            signCount: 1,
          }),
        },
      })
    },
  }
}
