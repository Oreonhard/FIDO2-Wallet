import Fastify, { type FastifyInstance } from "fastify"
import {
  authSessionPreHandler,
  installAuthSessionRequestDecoration,
  requireAuthSession,
} from "./auth/auth-session-middleware.ts"
import type { AuthSessionProvider, DevAuthSessionIssuer } from "./auth/auth-session-provider.ts"
import { registerDomainBindingRoutes } from "./domain-binding-routes.ts"
import { createInMemoryPairingService } from "./pairing/in-memory.ts"
import { registerPairingRoutes } from "./pairing/routes.ts"
import type { PairingService } from "./pairing/service.ts"
import { InMemoryWebAuthnChallengesRepository } from "./repositories/webauthn-challenges-repository.ts"
import { registerCredentialRoutes } from "./routes/credentials.ts"
import { registerDevSessionsRoute } from "./routes/dev-sessions.ts"
import { registerRecoveryRoutes } from "./routes/recovery.ts"
import { registerWalletRotationRoutes } from "./routes/wallet-rotation.ts"
import type { CredentialRevokeService } from "./services/credential-revoke-service.ts"
import type { DekRotationService } from "./services/dek-rotation-service.ts"
import { InMemoryRecoveryStore } from "./services/recovery-in-memory.ts"
import { RecoveryWrappingService } from "./services/recovery-wrapping-service.ts"
import type { Clock } from "./time.ts"
import {
  createInMemoryWalletCompletionService,
  type InMemoryWalletKeyWrappings,
} from "./wallet-completion/in-memory.ts"
import { registerWalletCompletionRoutes } from "./wallet-completion/routes.ts"
import type { WalletCompletionService } from "./wallet-completion/service.ts"
import {
  InMemoryWalletRegistrationCredentialsRepository,
  InMemoryWalletRegistrationTransactionBoundary,
  InMemoryWalletRegistrationWalletsRepository,
} from "./wallet-registration/in-memory.ts"
import { registerWalletRegistrationRoutes } from "./wallet-registration/routes.ts"
import { WalletRegistrationService } from "./wallet-registration/service.ts"
import { createInMemoryWalletUnlockService } from "./wallet-unlock/in-memory.ts"
import { registerWalletUnlockRoutes } from "./wallet-unlock/routes.ts"
import type { WalletUnlockService } from "./wallet-unlock/service.ts"
import { ChallengeService } from "./webauthn/challenge-service.ts"
import { RegistrationVerifier } from "./webauthn/registration-verifier.ts"
import { createRpConfig } from "./webauthn/rp-config.ts"

export type ServerMode = "development" | "test" | "production"

export type WalletRegistrationRouteComposition = {
  readonly service: WalletRegistrationService
}

export type WalletCompletionRouteComposition = {
  readonly service: WalletCompletionService
}

export type WalletUnlockRouteComposition = {
  readonly service: WalletUnlockService
}

export type RecoveryRouteComposition = {
  readonly service: RecoveryWrappingService
}

export type PairingRouteComposition = {
  readonly service: PairingService
}

export type CredentialRevokeRouteComposition = {
  readonly service: CredentialRevokeService
}

export type WalletRotationRouteComposition = {
  readonly service: DekRotationService
}

const NOT_FOUND_RESPONSE = {
  error: { code: "not_found", message: "Resource was not found" },
} as const

export function createServer(options: {
  readonly mode: ServerMode
  readonly sessionProvider: AuthSessionProvider
  readonly devSessionIssuer?: DevAuthSessionIssuer
  readonly clock: Clock
  readonly walletRegistration?: WalletRegistrationRouteComposition
  readonly walletCompletion?: WalletCompletionRouteComposition
  readonly walletUnlock?: WalletUnlockRouteComposition
  readonly recovery?: RecoveryRouteComposition
  readonly pairing?: PairingRouteComposition
  readonly credentialRevoke?: CredentialRevokeRouteComposition
  readonly rotation?: WalletRotationRouteComposition
  readonly onClose?: () => Promise<void>
}): FastifyInstance {
  const app = Fastify({ logger: false })
  const defaultWallet = createDefaultWalletServices(options.clock)
  installAuthSessionRequestDecoration(app)
  app.setNotFoundHandler((_request, reply) => reply.code(404).send(NOT_FOUND_RESPONSE))
  registerDomainBindingRoutes(app)
  if (options.devSessionIssuer !== undefined) {
    registerDevSessionsRoute(app, {
      mode: options.mode,
      issuer: options.devSessionIssuer,
      clock: options.clock,
    })
  }
  if (options.onClose !== undefined) app.addHook("onClose", options.onClose)
  app.get(
    "/v1/auth/session",
    {
      preHandler: authSessionPreHandler({
        provider: options.sessionProvider,
        clock: options.clock,
      }),
    },
    async (request, reply) => {
      const session = requireAuthSession(request)
      return reply.code(200).send({
        userId: session.userId,
        expiresAt: new Date(session.expiresAtMs).toISOString(),
      })
    },
  )
  registerWalletRegistrationRoutes(app, {
    sessionProvider: options.sessionProvider,
    clock: options.clock,
    service: options.walletRegistration?.service ?? defaultWallet.registration,
  })
  registerWalletCompletionRoutes(app, {
    sessionProvider: options.sessionProvider,
    clock: options.clock,
    service: options.walletCompletion?.service ?? defaultWallet.completion,
  })
  registerWalletUnlockRoutes(app, {
    sessionProvider: options.sessionProvider,
    clock: options.clock,
    service: options.walletUnlock?.service ?? defaultWallet.unlock,
  })
  registerRecoveryRoutes(app, {
    sessionProvider: options.sessionProvider,
    clock: options.clock,
    service: options.recovery?.service ?? defaultWallet.recovery,
  })
  registerPairingRoutes(app, {
    sessionProvider: options.sessionProvider,
    clock: options.clock,
    service: options.pairing?.service ?? defaultWallet.pairing,
  })
  if (options.credentialRevoke !== undefined) {
    registerCredentialRoutes(app, {
      sessionProvider: options.sessionProvider,
      clock: options.clock,
      service: options.credentialRevoke.service,
    })
  }
  if (options.rotation !== undefined) {
    registerWalletRotationRoutes(app, {
      sessionProvider: options.sessionProvider,
      clock: options.clock,
      service: options.rotation.service,
    })
  }
  return app
}

function createDefaultWalletServices(clock: Clock): {
  readonly registration: WalletRegistrationService
  readonly completion: WalletCompletionService
  readonly unlock: WalletUnlockService
  readonly recovery: RecoveryWrappingService
  readonly pairing: PairingService
} {
  const challengeRepository = new InMemoryWebAuthnChallengesRepository()
  const challenges = new ChallengeService({
    repository: challengeRepository,
    clock,
  })
  const wallets = new InMemoryWalletRegistrationWalletsRepository()
  const credentials = new InMemoryWalletRegistrationCredentialsRepository()
  const keyWrappings: InMemoryWalletKeyWrappings = new Map()
  const rpConfig = createRpConfig({
    rpName: "PRF Wallet",
    rpIds: ["wallet.example.test"],
    origins: ["https://wallet.example.test"],
  })
  const registrationVerifier = new RegistrationVerifier({ challenges, rpConfig })
  const registration = new WalletRegistrationService({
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
  })
  return {
    registration,
    completion: createInMemoryWalletCompletionService({
      wallets,
      credentials,
      challengeRepository,
      keyWrappings,
      clock,
      rpConfig,
    }),
    unlock: createInMemoryWalletUnlockService({
      wallets,
      credentials,
      challengeRepository,
      keyWrappings,
      clock,
      rpConfig,
    }),
    recovery: new RecoveryWrappingService({
      store: new InMemoryRecoveryStore({ wallets, credentials, keyWrappings }),
      challenges,
      registrationVerifier,
      rpConfig,
    }),
    pairing: createInMemoryPairingService({
      wallets,
      credentials,
      challengeRepository,
      clock,
      rpConfig,
    }),
  }
}
