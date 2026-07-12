import type { FastifyBaseLogger, FastifyInstance, FastifyReply } from "fastify"
import type { z } from "zod"
import { z as zod } from "zod"
import {
  RotationCompleteRequestSchema,
  RotationOptionsRequestSchema,
} from "../../../../packages/protocol/src/future-schemas.ts"
import { WalletIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { authSessionPreHandler, requireAuthSession } from "../auth/auth-session-middleware.ts"
import type { AuthSessionProvider } from "../auth/auth-session-provider.ts"
import { DekRotationError } from "../services/dek-rotation-errors.ts"
import type { DekRotationService } from "../services/dek-rotation-service.ts"
import type { Clock } from "../time.ts"

type ErrorResponse = { readonly error: { readonly code: string; readonly message: string } }

const INTERNAL_SERVER_ERROR_RESPONSE = {
  error: { code: "internal_server_error", message: "Internal server error" },
} as const
const WalletParamsSchema = zod.strictObject({ walletId: WalletIdSchema })

export function registerWalletRotationRoutes(
  app: FastifyInstance,
  options: {
    readonly sessionProvider: AuthSessionProvider
    readonly clock: Clock
    readonly service: DekRotationService
  },
): void {
  const preHandler = authSessionPreHandler({
    provider: options.sessionProvider,
    clock: options.clock,
  })

  app.post("/v1/wallets/:walletId/rotation/options", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = RotationOptionsRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.options(session.userId, params.data.walletId))
    } catch (error) {
      return handleRotationRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/wallets/:walletId/rotation/complete", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = RotationCompleteRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(200)
        .send(await options.service.complete(session.userId, params.data.walletId, parsed.data))
    } catch (error) {
      return handleRotationRouteError(error, reply, request.log)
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

function handleRotationRouteError(
  error: unknown,
  reply: FastifyReply,
  log: FastifyBaseLogger,
): FastifyReply {
  if (error instanceof DekRotationError) {
    switch (error.code) {
      case "wallet_not_found":
        return sendError(reply, 404, error.code, error.message)
      case "invalid_aad_hash":
        return sendError(reply, 400, error.code, error.message)
      case "rotation_conflict":
        return sendError(reply, 409, error.code, error.message)
      default:
        return assertNever(error.code)
    }
  }
  log.error({ err: error }, "wallet_rotation.unexpected_error")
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
  throw new TypeError(`Unexpected wallet rotation route state: ${JSON.stringify(value)}`)
}
