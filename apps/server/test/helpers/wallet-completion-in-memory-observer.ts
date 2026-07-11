import type { FastifyInstance } from "fastify"
import type { CredentialId, WalletId } from "../../../../packages/protocol/src/ids.ts"
import { UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { StoredWallet } from "../../src/repositories/wallets-repository.ts"
import { InMemoryWebAuthnChallengesRepository } from "../../src/repositories/webauthn-challenges-repository.ts"
import { createServer } from "../../src/server.ts"
import {
  InMemoryWalletCompletionStore,
  InMemoryWalletCompletionTransactionBoundary,
} from "../../src/wallet-completion/in-memory.ts"
import type {
  WalletCompletionKeyWrappingWrite,
  WalletCompletionResult,
} from "../../src/wallet-completion/repositories.ts"
import { WalletCompletionService } from "../../src/wallet-completion/service.ts"
import {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationTransactionBoundary,
  InMemoryWalletRegistrationWalletsRepository,
} from "../../src/wallet-registration/in-memory.ts"
import { WalletRegistrationService } from "../../src/wallet-registration/service.ts"
import { AssertionVerifier } from "../../src/webauthn/assertion-verifier.ts"
import { ChallengeService } from "../../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import { FakeClock } from "./fake-clock.ts"

const USER_ID = UserIdSchema.parse("user_alice")
const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

export const TODO8_RAW_ERROR_LEAK_PATTERN =
  /P0001|SQLSTATE|todo8_raw_sentinel|constraint|table|wallets|wallet_key_wrappings/iu

export type Todo8CompletionSnapshot = {
  readonly walletStatus: StoredWallet["status"]
  readonly prfSelfTestPassed: boolean
  readonly challengeConsumed: boolean
  readonly encryptedBlobCount: number
  readonly keyWrappingCount: number
}

export type ObservedTodo8CompletionApp = {
  readonly app: FastifyInstance
  readonly token: string
  readonly wallets: InMemoryWalletRegistrationWalletsRepository
  readonly credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly challengeRepository: InMemoryWebAuthnChallengesRepository
  readonly completionStore: InjectableWalletCompletionStore
}

export class InjectedTodo8CompleteError extends Error {
  readonly name = "InjectedTodo8CompleteError"
  readonly code = "P0001"
  readonly constraint = "todo8_complete_wallet_constraint"
  readonly table = "wallets"

  constructor() {
    super(
      "todo8_raw_sentinel SQLSTATE P0001 constraint todo8_complete_wallet_constraint table wallets",
    )
  }
}

export class InjectableWalletCompletionStore extends InMemoryWalletCompletionStore {
  #completeFailure: Error | undefined

  failNextCompleteWith(error: Error): void {
    this.#completeFailure = error
  }

  clearCompleteFailure(): void {
    this.#completeFailure = undefined
  }

  override async completeWallet(input: {
    readonly userId: Parameters<InMemoryWalletCompletionStore["completeWallet"]>[0]["userId"]
    readonly walletId: Parameters<InMemoryWalletCompletionStore["completeWallet"]>[0]["walletId"]
    readonly expectedWalletVersion: number
    readonly ciphertext: Parameters<
      InMemoryWalletCompletionStore["completeWallet"]
    >[0]["ciphertext"]
    readonly keyWrapping: WalletCompletionKeyWrappingWrite
  }): Promise<WalletCompletionResult> {
    const failure = this.#completeFailure
    if (failure !== undefined) {
      this.#completeFailure = undefined
      throw failure
    }
    return super.completeWallet(input)
  }
}

export async function createObservedTodo8CompletionApp(): Promise<ObservedTodo8CompletionApp> {
  const clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const provider = new InMemoryAuthSessionProvider()
  const challengeRepository = new InMemoryWebAuthnChallengesRepository()
  const challenges = new ChallengeService({ repository: challengeRepository, clock })
  const wallets = new InMemoryWalletRegistrationWalletsRepository()
  const credentials = new InMemoryWalletRegistrationCredentialsRepository()
  const rpConfig = createRpConfig({
    rpName: "PRF Wallet",
    rpIds: [RP_ID],
    origins: [ORIGIN],
  })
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
  const completionStore = new InjectableWalletCompletionStore({ wallets, credentials })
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
  const app = createServer({
    mode: "test",
    sessionProvider: provider,
    clock,
    walletRegistration: { service: registration },
    walletCompletion: { service: completion },
  })
  const session = await provider.issueDevSession({
    userId: USER_ID,
    expiresAtMs: clock.nowMs() + 600_000,
  })
  return { app, token: session.token, wallets, credentials, challengeRepository, completionStore }
}

export async function todo8CompletionSnapshot(input: {
  readonly observed: ObservedTodo8CompletionApp
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly challenge: string
}): Promise<Todo8CompletionSnapshot> {
  const wallet = await input.observed.wallets.findById(USER_ID, input.walletId)
  const credential = await input.observed.credentials.findById(USER_ID, input.credentialId)
  if (wallet === undefined) throw new TypeError("Expected wallet to exist")
  if (credential === undefined) throw new TypeError("Expected credential to exist")
  return {
    walletStatus: wallet.status,
    prfSelfTestPassed: credential.prfSelfTestPassed,
    challengeConsumed: challengeConsumed(input.observed, input.challenge),
    encryptedBlobCount: encryptedBlobCount(input.observed),
    keyWrappingCount: input.observed.completionStore.snapshotForTransaction().size,
  }
}

function challengeConsumed(observed: ObservedTodo8CompletionApp, challenge: string): boolean {
  for (const stored of observed.challengeRepository.snapshotForTransaction().values()) {
    if (stored.challenge === challenge) return stored.consumedAtMs !== null
  }
  throw new TypeError("Expected self-test challenge to exist")
}

function encryptedBlobCount(observed: ObservedTodo8CompletionApp): number {
  return [...observed.wallets.snapshotForTransaction().values()].filter(
    (wallet) => wallet.encryptedBlob !== null,
  ).length
}
