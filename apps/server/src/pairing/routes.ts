import type { FastifyBaseLogger, FastifyInstance, FastifyReply } from "fastify"
import type { z } from "zod"
import { z as zod } from "zod"
import { PairingIdSchema, WalletIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { authSessionPreHandler, requireAuthSession } from "../auth/auth-session-middleware.ts"
import type { AuthSessionProvider } from "../auth/auth-session-provider.ts"
import type { Clock } from "../time.ts"
import { ChallengeError } from "../webauthn/challenge-service.ts"
import { WebAuthnVerificationError } from "../webauthn/registration-verifier.ts"
import { PairingError } from "./errors.ts"
import {
  PairingApproveRequestSchema,
  PairingCompleteRequestSchema,
  PairingDekTransferRequestSchema,
  PairingJoinRequestSchema,
  PairingSessionsRequestSchema,
} from "./schema-types.ts"
import type { PairingService } from "./service.ts"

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
const PairingParamsSchema = zod.strictObject({ sessionId: PairingIdSchema })

export function registerPairingRoutes(
  app: FastifyInstance,
  options: {
    readonly sessionProvider: AuthSessionProvider
    readonly clock: Clock
    readonly service: PairingService
  },
): void {
  const preHandler = authSessionPreHandler({
    provider: options.sessionProvider,
    clock: options.clock,
  })

  app.post("/v1/wallets/:walletId/pairing/sessions", { preHandler }, async (request, reply) => {
    const params = WalletParamsSchema.safeParse(request.params)
    const parsed = PairingSessionsRequestSchema.safeParse(request.body)
    if (!params.success) return sendInvalidPayload(reply, params.error)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply
        .code(201)
        .send(await options.service.create(session.userId, params.data.walletId, parsed.data))
    } catch (error) {
      return handlePairingRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/pairing/:sessionId/join", { preHandler }, async (request, reply) => {
    const parsed = parsePairingRequest(request.params, request.body, PairingJoinRequestSchema)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply.code(200).send(await options.service.join(session.userId, parsed.data))
    } catch (error) {
      return handlePairingRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/pairing/:sessionId/approve", { preHandler }, async (request, reply) => {
    const parsed = parsePairingRequest(request.params, request.body, PairingApproveRequestSchema)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply.code(200).send(await options.service.approve(session.userId, parsed.data))
    } catch (error) {
      return handlePairingRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/pairing/:sessionId/dek-transfer", { preHandler }, async (request, reply) => {
    const parsed = parsePairingRequest(
      request.params,
      request.body,
      PairingDekTransferRequestSchema,
    )
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply.code(200).send(await options.service.transfer(session.userId, parsed.data))
    } catch (error) {
      return handlePairingRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/pairing/:sessionId/complete", { preHandler }, async (request, reply) => {
    const parsed = parsePairingRequest(request.params, request.body, PairingCompleteRequestSchema)
    if (!parsed.success) return sendInvalidPayload(reply, parsed.error)
    const session = requireAuthSession(request)
    try {
      return reply.code(200).send(await options.service.complete(session.userId, parsed.data))
    } catch (error) {
      return handlePairingRouteError(error, reply, request.log)
    }
  })
}

function parsePairingRequest<T extends { readonly sessionId: string }>(
  rawParams: unknown,
  rawBody: unknown,
  schema: z.ZodType<T>,
):
  | { readonly success: true; readonly data: T }
  | { readonly success: false; readonly error: z.ZodError } {
  const params = PairingParamsSchema.safeParse(rawParams)
  const body = schema.safeParse(rawBody)
  if (!params.success) return { success: false, error: params.error }
  if (!body.success) return { success: false, error: body.error }
  if (params.data.sessionId === body.data.sessionId) return { success: true, data: body.data }
  const mismatch = schema.safeParse({ ...body.data, sessionId: params.data.sessionId.slice(0, -1) })
  return { success: false, error: mismatch.success ? new zod.ZodError([]) : mismatch.error }
}

function sendInvalidPayload(reply: FastifyReply, _error: z.ZodError): FastifyReply {
  return sendError(reply, 400, "invalid_api_payload", "Request payload is invalid")
}

function handlePairingRouteError(
  error: unknown,
  reply: FastifyReply,
  log: FastifyBaseLogger,
): FastifyReply {
  if (error instanceof PairingError) return handlePairingError(error, reply)
  if (error instanceof ChallengeError) return handleChallengeError(error, reply)
  if (error instanceof WebAuthnVerificationError) return handleAssertionError(error, reply)
  log.error({ err: error }, "pairing.unexpected_error")
  return reply.code(500).send(INTERNAL_SERVER_ERROR_RESPONSE)
}

function handlePairingError(error: PairingError, reply: FastifyReply): FastifyReply {
  switch (error.code) {
    case "wallet_not_found":
    case "pairing_session_not_found":
      return sendError(reply, 404, error.code, error.message)
    case "pairing_session_expired":
      return sendError(reply, 410, error.code, error.message)
    case "invalid_aad_hash":
      return sendError(reply, 400, error.code, error.message)
    case "credential_map_mismatch":
    case "pairing_state_conflict":
    case "pairing_sas_mismatch":
    case "pairing_transcript_mismatch":
    case "pairing_credential_mismatch":
      return sendError(reply, 409, error.code, error.message)
    default:
      return assertNever(error.code)
  }
}

function handleChallengeError(error: ChallengeError, reply: FastifyReply): FastifyReply {
  switch (error.code) {
    case "challenge_not_found":
    case "challenge_reused":
    case "challenge_expired":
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

function handleAssertionError(error: WebAuthnVerificationError, reply: FastifyReply): FastifyReply {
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
  throw new TypeError(`Unexpected pairing route state: ${JSON.stringify(value)}`)
}
