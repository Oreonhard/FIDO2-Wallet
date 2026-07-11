import type { FastifyInstance } from "fastify"
import type { CredentialId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import { CredentialIdSchema, UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import {
  UnlockOptionsResponseSchema,
  UnlockVerifyResponseSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import { InMemoryWebAuthnChallengesRepository } from "../../src/repositories/webauthn-challenges-repository.ts"
import { createServer } from "../../src/server.ts"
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
import {
  completePayload,
  prfInputFor,
  type RegisteredWalletFixture,
  selfTestOptions,
  verifySelfTestWithOptions,
} from "./prf-self-test-complete-fixture.ts"
import { initWallet, issueBearer, ORIGIN, RP_ID } from "./wallet-init-registration-fixture.ts"
import { createTestAuthenticator, type TestAuthenticator } from "./webauthn-fixture.ts"

const USER_ID = UserIdSchema.parse("user_alice")

export type UnlockFixture = RegisteredWalletFixture & {
  readonly options: () => Promise<ReturnType<typeof UnlockOptionsResponseSchema.parse>>
  readonly verify: (input: { readonly challenge: string; readonly signCount: number }) => Promise<{
    readonly statusCode: number
    readonly body: unknown
  }>
  readonly revokeCredential: () => Promise<void>
  readonly addLowerVersionWrapping: () => Promise<CredentialId>
}

export async function completedWalletFixture(): Promise<UnlockFixture> {
  const observed = createObservedUnlockApp()
  const token = await issueBearer(observed.app, "user_alice")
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
  const complete = await observed.app.inject({
    method: "POST",
    url: `/v1/wallets/${initialized.walletId}/complete`,
    headers: { authorization: `Bearer ${token}` },
    payload: completePayload({
      walletId: initialized.walletId,
      credentialId: registered.credentialId,
      prfInput: prfInputFor(selfTest, registered.credentialId),
    }),
  })
  if (complete.statusCode !== 200) throw new TypeError(`complete failed: ${complete.statusCode}`)
  return {
    app: observed.app,
    token,
    walletId: initialized.walletId,
    credentialId: registered.credentialId,
    authenticator,
    options: async () => {
      const response = await observed.app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/unlock/options`,
        headers: { authorization: `Bearer ${token}` },
        payload: {},
      })
      return UnlockOptionsResponseSchema.parse(response.json())
    },
    verify: async (input) => {
      const response = await observed.app.inject({
        method: "POST",
        url: `/v1/wallets/${initialized.walletId}/unlock/verify`,
        headers: { authorization: `Bearer ${token}` },
        payload: {
          credentialId: registered.credentialId,
          assertionResponse: authenticator.assertionResponse({
            challenge: input.challenge,
            origin: ORIGIN,
            signCount: input.signCount,
          }),
        },
      })
      return { statusCode: response.statusCode, body: response.json() }
    },
    revokeCredential: () => observed.revokeCredential(registered.credentialId),
    addLowerVersionWrapping: () => observed.addLowerVersionWrapping(initialized.walletId),
  }
}

type ObservedUnlockApp = {
  readonly app: FastifyInstance
  readonly register: (
    walletId: WalletId,
    challenge: string,
    token: string,
    authenticator: TestAuthenticator,
  ) => Promise<{ readonly credentialId: CredentialId }>
  readonly revokeCredential: (credentialId: CredentialId) => Promise<void>
  readonly addLowerVersionWrapping: (walletId: WalletId) => Promise<CredentialId>
}

function createObservedUnlockApp(): ObservedUnlockApp {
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
  const registration = new WalletRegistrationService({
    wallets,
    credentials,
    challenges,
    registrationVerifier: new RegistrationVerifier({ challenges, rpConfig }),
    rpConfig,
    transactionBoundary: new InMemoryWalletRegistrationTransactionBoundary({
      wallets,
      credentials,
      challengeRepository,
      clock,
      rpConfig,
    }),
  })
  const completion = new WalletCompletionService({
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
  })
  const unlock = new WalletUnlockService({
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
  })
  const app = createServer({
    mode: "test",
    sessionProvider: provider,
    devSessionIssuer: provider,
    clock,
    walletRegistration: { service: registration },
    walletCompletion: { service: completion },
    walletUnlock: { service: unlock },
  })
  return {
    app,
    register: async (walletId, challenge, token, authenticator) => {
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
      const body = response.json()
      return { credentialId: CredentialIdSchema.parse(body.credentialId) }
    },
    revokeCredential: (credentialId) => unlockStore.revokeCredentialForTest(USER_ID, credentialId),
    addLowerVersionWrapping: (walletId) =>
      unlockStore.addLowerVersionWrappingForTest(USER_ID, walletId),
  }
}

export function forbiddenUnlockMaterialPattern(): RegExp {
  return /encryptedWalletBlob|wrappedDEK|walletDEK|rawDEK|KEK|plaintext|prfOutput|secret/iu
}

export { UnlockVerifyResponseSchema }
