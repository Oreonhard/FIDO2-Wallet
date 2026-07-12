import type { FastifyBaseLogger, FastifyInstance, FastifyReply } from "fastify"
import type { z } from "zod"
import { z as zod } from "zod"
import { CredentialRevokeRequestSchema } from "../../../../packages/protocol/src/future-schemas.ts"
import { CredentialIdSchema, WalletIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { authSessionPreHandler, requireAuthSession } from "../auth/auth-session-middleware.ts"
import type { AuthSessionProvider } from "../auth/auth-session-provider.ts"
import {
  CredentialRevokeError,
  type CredentialRevokeService,
} from "../services/credential-revoke-service.ts"
import type { Clock } from "../time.ts"

type ErrorResponse = { readonly error: { readonly code: string; readonly message: string } }

const INTERNAL_SERVER_ERROR_RESPONSE = {
  error: { code: "internal_server_error", message: "Internal server error" },
} as const
const ParamsSchema = zod.strictObject({
  walletId: WalletIdSchema,
  credentialId: CredentialIdSchema,
})

export function registerCredentialRoutes(
  app: FastifyInstance,
  options: {
    readonly sessionProvider: AuthSessionProvider
    readonly clock: Clock
    readonly service: CredentialRevokeService
  },
): void {
  const preHandler = authSessionPreHandler({
    provider: options.sessionProvider,
    clock: options.clock,
  })

  app.post(
    "/v1/wallets/:walletId/credentials/:credentialId/revoke",
    { preHandler },
    async (request, reply) => {
      const params = ParamsSchema.safeParse(request.params)
      const parsed = CredentialRevokeRequestSchema.safeParse(request.body)
      if (!params.success) return sendInvalidPayload(reply, params.error)
      if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
      const session = requireAuthSession(request)
      try {
        return reply
          .code(200)
          .send(
            await options.service.revoke(
              session.userId,
              params.data.walletId,
              params.data.credentialId,
              parsed.data,
            ),
          )
      } catch (error) {
        return handleCredentialRouteError(error, reply, request.log)
      }
    },
  )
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

function handleCredentialRouteError(
  error: unknown,
  reply: FastifyReply,
  log: FastifyBaseLogger,
): FastifyReply {
  if (error instanceof CredentialRevokeError) {
    switch (error.code) {
      case "wallet_not_found":
        return sendError(reply, 404, error.code, error.message)
      case "credential_not_active":
      case "credential_revoke_conflict":
        return sendError(reply, 409, error.code, error.message)
      default:
        return assertNever(error.code)
    }
  }
  log.error({ err: error }, "credential_revoke.unexpected_error")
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
  throw new TypeError(`Unexpected credential route state: ${JSON.stringify(value)}`)
}
