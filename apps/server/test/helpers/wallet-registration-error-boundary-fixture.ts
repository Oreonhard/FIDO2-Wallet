import type { FastifyInstance } from "fastify"
import { type UserId, UserIdSchema, type WalletId } from "../../../../packages/protocol/src/ids.ts"
import { InMemoryAuthSessionProvider } from "../../src/auth/auth-session-provider.ts"
import type { StoredWallet } from "../../src/repositories/wallets-repository.ts"
import { InMemoryWebAuthnChallengesRepository } from "../../src/repositories/webauthn-challenges-repository.ts"
import { createServer } from "../../src/server.ts"
import type { Clock } from "../../src/time.ts"
import type {
  RegisteredCredentialWrite,
  WalletRegistrationCredentialsRepository,
  WalletRegistrationWalletsRepository,
} from "../../src/wallet-registration/repositories.ts"
import { WalletRegistrationService } from "../../src/wallet-registration/service.ts"
import { ChallengeService } from "../../src/webauthn/challenge-service.ts"
import { RegistrationVerifier } from "../../src/webauthn/registration-verifier.ts"
import { createRpConfig } from "../../src/webauthn/rp-config.ts"
import { FakeClock } from "./fake-clock.ts"

export const RAW_ERROR_LEAK_PATTERN =
  /P0001|23505|constraint|trigger|raw message|stack|cause|todo7|injected service failure|credential insert failure|webauthn_credentials/iu

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

class ThrowingWalletsRepository implements WalletRegistrationWalletsRepository {
  async create(): Promise<boolean> {
    throw new Error(
      "todo7 P0001 injected service failure constraint trigger raw message stack cause 23505",
    )
  }

  async findById(_userId: UserId, _walletId: WalletId): Promise<StoredWallet | undefined> {
    return undefined
  }
}

class UnusedCredentialsRepository implements WalletRegistrationCredentialsRepository {
  async create(_input: RegisteredCredentialWrite): Promise<boolean> {
    return false
  }
}

export async function createInjectedWalletInitFailureApp(): Promise<{
  readonly app: FastifyInstance
  readonly token: string
}> {
  const clock: Clock = new FakeClock(Date.parse("2026-07-10T00:00:00.000Z"))
  const provider = new InMemoryAuthSessionProvider()
  const challenges = new ChallengeService({
    repository: new InMemoryWebAuthnChallengesRepository(),
    clock,
  })
  const rpConfig = createRpConfig({
    rpName: "PRF Wallet",
    rpIds: [RP_ID],
    origins: [ORIGIN],
  })
  const service = new WalletRegistrationService({
    wallets: new ThrowingWalletsRepository(),
    credentials: new UnusedCredentialsRepository(),
    challenges,
    registrationVerifier: new RegistrationVerifier({ challenges, rpConfig }),
    rpConfig,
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
  return { app, token: session.token }
}
