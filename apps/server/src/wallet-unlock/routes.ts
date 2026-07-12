import type { FastifyBaseLogger, FastifyInstance, FastifyReply } from "fastify"
import type { z } from "zod"
import { z as zod } from "zod"
import { WalletIdSchema } from "../../../../packages/protocol/src/ids.ts"
import {
  UnlockOptionsRequestSchema,
  UnlockVerifyRequestSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import { authSessionPreHandler, requireAuthSession } from "../auth/auth-session-middleware.ts"
import type { AuthSessionProvider } from "../auth/auth-session-provider.ts"
import type { Clock } from "../time.ts"
import { ChallengeError } from "../webauthn/challenge-service.ts"
import { WebAuthnVerificationError } from "../webauthn/registration-verifier.ts"
import { WalletUnlockError } from "./errors.ts"
import type { WalletUnlockService } from "./service.ts"

type ErrorResponse = {
  readonly error: {
    readonly code: string
    readonly message: string
  }
}

const INTERNAL_SERVER_ERROR_RESPONSE = {
  error: { code: "internal_server_error", message: "Internal server error" },
} as const
const WalletParamsSchema = zod.strictObject({ walletId: WalletIdSchema })

export function registerWalletUnlockRoutes(
  app: FastifyInstance,
  options: {
    readonly sessionProvider: AuthSessionProvider
    readonly clock: Clock
    readonly service: WalletUnlockService
  },
): void {
  const preHandler = authSessionPreHandler({
    provider: options.sessionProvider,
    clock: options.clock,
  })

  app.post("/v1/wallets/:walletId/unlock/options", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = UnlockOptionsRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.options(session.userId, params.data.walletId))
    } catch (error) {
      return handleWalletUnlockRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/wallets/:walletId/unlock/verify", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = UnlockVerifyRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.verify(session.userId, params.data.walletId, parsed.data))
    } catch (error) {
      return handleWalletUnlockRouteError(error, reply, request.log)
    }
  })
}

function sendInvalidPayload(reply: FastifyReply, error: z.ZodError): FastifyReply {
  return sendError(reply, 400, validationCode(error), "Request payload is invalid")
}

function validationCode(error: z.ZodError): string {
  for (const issue of error.issues) {
    if (issue.message.startsWith("forbidden_server_secret")) return "forbidden_server_secret"
    if (issue.message.startsWith("non_plain_input")) return "non_plain_input"
    if (issue.message.startsWith("request_too_complex")) return "request_too_complex"
  }
  return "invalid_api_payload"
}

function handleWalletUnlockRouteError(
  error: unknown,
  reply: FastifyReply,
  log: FastifyBaseLogger,
): FastifyReply {
  if (error instanceof WalletUnlockError) return handleWalletUnlockError(error, reply)
  if (error instanceof ChallengeError) return handleChallengeError(error, reply)
  if (error instanceof WebAuthnVerificationError) {
    switch (error.code) {
      case "assertion_response_invalid":
      case "assertion_invalid":
      case "sign_count_clone_suspected":
        return sendError(reply, 400, error.code, error.message)
      case "registration_response_invalid":
      case "registration_invalid":
        return sendError(reply, 400, error.code, error.message)
      default:
        return assertNever(error.code)
    }
  }
  log.error({ err: error }, "wallet_unlock.unexpected_error")
  return reply.code(500).send(INTERNAL_SERVER_ERROR_RESPONSE)
}

function handleWalletUnlockError(error: WalletUnlockError, reply: FastifyReply): FastifyReply {
  switch (error.code) {
    case "wallet_not_found":
      return sendError(reply, 404, error.code, error.message)
    case "credential_revoked":
      return sendError(reply, 403, error.code, error.message)
    case "credential_map_mismatch":
      return sendError(reply, 400, error.code, error.message)
    case "no_eligible_credentials":
    case "wallet_unlock_conflict":
      return sendError(reply, 409, error.code, error.message)
    default:
      return assertNever(error.code)
  }
}

function handleChallengeError(error: ChallengeError, reply: FastifyReply): FastifyReply {
  switch (error.code) {
    case "challenge_reused":
    case "challenge_expired":
    case "challenge_not_found":
    case "challenge_ceremony_mismatch":
    case "challenge_ttl_invalid":
    case "challenge_id_collision":
      return sendError(reply, 409, error.code, error.message)
    case "challenge_user_mismatch":
      return sendError(reply, 404, "wallet_not_found", "Wallet was not found")
    default:
      return assertNever(error.code)
  }
}

function sendError(
  reply: FastifyReply,
  statusCode: number,
  code: string,
  message: string,
): FastifyReply {
  const body: ErrorResponse = { error: { code, message } }
  return reply.code(statusCode).send(body)
}

function assertNever(value: never): never {
  throw new TypeError(`Unexpected wallet unlock route state: ${JSON.stringify(value)}`)
}
