import type { FastifyBaseLogger, FastifyInstance, FastifyReply } from "fastify"
import type { z } from "zod"
import { z as zod } from "zod"
import {
  RecoveryCompleteRequestSchema,
  RecoveryOptionsRequestSchema,
  RecoveryWrappingsRequestSchema,
} from "../../../../packages/protocol/src/future-schemas.ts"
import { WalletIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { authSessionPreHandler, requireAuthSession } from "../auth/auth-session-middleware.ts"
import type { AuthSessionProvider } from "../auth/auth-session-provider.ts"
import { RecoveryError } from "../services/recovery-errors.ts"
import type { RecoveryWrappingService } from "../services/recovery-wrapping-service.ts"
import type { Clock } from "../time.ts"
import { ChallengeError } from "../webauthn/challenge-service.ts"
import { WebAuthnVerificationError } from "../webauthn/registration-verifier.ts"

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

export function registerRecoveryRoutes(
  app: FastifyInstance,
  options: {
    readonly sessionProvider: AuthSessionProvider
    readonly clock: Clock
    readonly service: RecoveryWrappingService
  },
): void {
  const preHandler = authSessionPreHandler({
    provider: options.sessionProvider,
    clock: options.clock,
  })

  app.post("/v1/wallets/:walletId/recovery/wrappings", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = RecoveryWrappingsRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.wrappings(session.userId, params.data.walletId, parsed.data))
    } catch (error) {
      return handleRecoveryRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/wallets/:walletId/recovery/options", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = RecoveryOptionsRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.options(session.userId, params.data.walletId))
    } catch (error) {
      return handleRecoveryRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/wallets/:walletId/recovery/complete", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = RecoveryCompleteRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.complete(session.userId, params.data.walletId, parsed.data))
    } catch (error) {
      return handleRecoveryRouteError(error, reply, request.log)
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

function handleRecoveryRouteError(
  error: unknown,
  reply: FastifyReply,
  log: FastifyBaseLogger,
): FastifyReply {
  if (error instanceof RecoveryError) {
    switch (error.code) {
      case "wallet_not_found":
        return sendError(reply, 404, error.code, error.message)
      case "recovery_conflict":
        return sendError(reply, 409, error.code, error.message)
      case "invalid_aad_hash":
        return sendError(reply, 400, error.code, error.message)
      default:
        return assertNever(error.code)
    }
  }
  if (error instanceof ChallengeError) {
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
  if (error instanceof WebAuthnVerificationError) {
    switch (error.code) {
      case "registration_response_invalid":
      case "registration_invalid":
      case "assertion_response_invalid":
      case "assertion_invalid":
      case "sign_count_clone_suspected":
        return sendError(reply, 400, error.code, error.message)
      default:
        return assertNever(error.code)
    }
  }
  log.error({ err: error }, "recovery.unexpected_error")
  return reply.code(500).send(INTERNAL_SERVER_ERROR_RESPONSE)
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
  throw new TypeError(`Unexpected recovery route state: ${JSON.stringify(value)}`)
}
