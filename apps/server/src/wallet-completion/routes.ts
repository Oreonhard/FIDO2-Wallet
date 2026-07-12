import type { FastifyBaseLogger, FastifyInstance, FastifyReply } from "fastify"
import type { z } from "zod"
import { z as zod } from "zod"
import { WalletIdSchema } from "../../../../packages/protocol/src/ids.ts"
import {
  PrfSelfTestOptionsRequestSchema,
  PrfSelfTestVerifyRequestSchema,
  WalletCompleteRequestSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import { authSessionPreHandler, requireAuthSession } from "../auth/auth-session-middleware.ts"
import type { AuthSessionProvider } from "../auth/auth-session-provider.ts"
import { WalletVersionConflictError } from "../errors/wallet-version-conflict.ts"
import type { Clock } from "../time.ts"
import { ChallengeError } from "../webauthn/challenge-service.ts"
import { WebAuthnVerificationError } from "../webauthn/registration-verifier.ts"
import { WalletCompletionError } from "./errors.ts"
import type { WalletCompletionService } from "./service.ts"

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

export function registerWalletCompletionRoutes(
  app: FastifyInstance,
  options: {
    readonly sessionProvider: AuthSessionProvider
    readonly clock: Clock
    readonly service: WalletCompletionService
  },
): void {
  const preHandler = authSessionPreHandler({
    provider: options.sessionProvider,
    clock: options.clock,
  })

  app.post(
    "/v1/wallets/:walletId/prf-self-test/options",
    { preHandler },
    async (request, reply) => {
      const params = WalletParamsSchema.safeParse(request.params)
      const parsed = PrfSelfTestOptionsRequestSchema.safeParse(request.body)
      if (!params.success) return sendInvalidPayload(reply, params.error)
      if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
      const session = requireAuthSession(request)
      try {
        return reply
          .code(200)
          .send(await options.service.options(session.userId, params.data.walletId))
      } catch (error) {
        return handleWalletCompletionRouteError(error, reply, request.log)
      }
    },
  )

  app.post("/v1/wallets/:walletId/prf-self-test/verify", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = PrfSelfTestVerifyRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.verify(session.userId, params.data.walletId, parsed.data))
    } catch (error) {
      return handleWalletCompletionRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/wallets/:walletId/complete", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = WalletCompleteRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.complete(session.userId, params.data.walletId, parsed.data))
    } catch (error) {
      return handleWalletCompletionRouteError(error, reply, request.log)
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

function handleWalletCompletionRouteError(
  error: unknown,
  reply: FastifyReply,
  log: FastifyBaseLogger,
): FastifyReply {
  if (error instanceof WalletCompletionError) return handleWalletCompletionError(error, reply)
  if (error instanceof WalletVersionConflictError) {
    return sendError(reply, 409, error.code, error.message)
  }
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
  log.error({ err: error }, "wallet_completion.unexpected_error")
  return reply.code(500).send(INTERNAL_SERVER_ERROR_RESPONSE)
}

function handleWalletCompletionError(
  error: WalletCompletionError,
  reply: FastifyReply,
): FastifyReply {
  switch (error.code) {
    case "wallet_not_found":
      return sendError(reply, 404, error.code, error.message)
    case "credential_map_mismatch":
    case "invalid_aad_hash":
      return sendError(reply, 400, error.code, error.message)
    case "prf_self_test_required":
      return sendError(reply, 403, error.code, error.message)
    case "wallet_already_completed":
    case "no_eligible_credentials":
    case "stale_wallet_version":
    case "wallet_completion_conflict":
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
  throw new TypeError(`Unexpected wallet completion route state: ${JSON.stringify(value)}`)
}
