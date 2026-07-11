import type { FastifyInstance } from "fastify"
import { UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import { InMemoryWebAuthnChallengesRepository } from "../../src/repositories/webauthn-challenges-repository.ts"
import { createServer } from "../../src/server.ts"
import {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationTransactionBoundary,
  InMemoryWalletRegistrationWalletsRepository,
} from "../../src/wallet-registration/in-memory.ts"
import { WalletRegistrationService } from "../../src/wallet-registration/service.ts"
import { ChallengeService } from "../../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import { FakeClock } from "./fake-clock.ts"

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

export type ObservedInMemoryRegistrationApp = {
  readonly app: FastifyInstance
  readonly token: string
  readonly credentials: InMemoryWalletRegistrationCredentialsRepository
  readonly challengeRepository: InMemoryWebAuthnChallengesRepository
}

export async function createObservedInMemoryRegistrationApp(): Promise<ObservedInMemoryRegistrationApp> {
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
  const service = new WalletRegistrationService({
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
  const app = createServer({
    mode: "test",
    sessionProvider: provider,
    clock,
    walletRegistration: { service },
  })
  const session = await provider.issueDevSession({
    userId: UserIdSchema.parse("user_alice"),
    expiresAtMs: clock.nowMs() + 600_000,
  })
  return { app, token: session.token, credentials, challengeRepository }
}

export function inMemoryCredentialCount(
  observed: ObservedInMemoryRegistrationApp,
  webAuthnCredentialId: string,
): number {
  const snapshot = observed.credentials.snapshotForTransaction()
  return [...snapshot.credentials.values()].filter(
    (credential) => credential.webAuthnCredentialId === webAuthnCredentialId,
  ).length
}

export function inMemoryChallengeConsumed(
  observed: ObservedInMemoryRegistrationApp,
  challenge: string,
): boolean {
  for (const stored of observed.challengeRepository.snapshotForTransaction().values()) {
    if (stored.challenge === challenge) return stored.consumedAtMs !== null
  }
  throw new TypeError("Expected in-memory challenge to exist")
}
