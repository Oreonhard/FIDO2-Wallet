import type { FastifyBaseLogger, FastifyInstance, FastifyReply } from "fastify"
import type { z } from "zod"
import { z as zod } from "zod"
import { WalletIdSchema } from "../../../../packages/protocol/src/ids.ts"
import { DeviceNameSchema } from "../../../../packages/protocol/src/schema-primitives.ts"
import {
  RegistrationVerifyRequestSchema,
  WalletInitRequestSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import { findServerRequestGuardIssue } from "../../../../packages/protocol/src/server-request-guard.ts"
import { authSessionPreHandler, requireAuthSession } from "../auth/auth-session-middleware.ts"
import type { AuthSessionProvider } from "../auth/auth-session-provider.ts"
import type { Clock } from "../time.ts"
import { ChallengeError } from "../webauthn/challenge-service.ts"
import { WebAuthnVerificationError } from "../webauthn/registration-verifier.ts"
import { WalletRegistrationError, type WalletRegistrationService } from "./service.ts"

type ErrorResponse = {
  readonly error: {
    readonly code: string
    readonly message: string
  }
}

const INTERNAL_SERVER_ERROR_RESPONSE = {
  error: { code: "internal_server_error", message: "Internal server error" },
} as const

const RegistrationVerifyOwnershipSchema = zod
  .unknown()
  .superRefine((value, context) => {
    const issue = findServerRequestGuardIssue(value)
    if (issue === undefined) return
    context.addIssue({
      code: "custom",
      path: [...issue.zodPath],
      message: `${issue.code} at ${issue.path}`,
    })
  })
  .pipe(
    zod
      .object({
        walletId: WalletIdSchema,
        deviceName: DeviceNameSchema,
      })
      .passthrough(),
  )

export function registerWalletRegistrationRoutes(
  app: FastifyInstance,
  options: {
    readonly sessionProvider: AuthSessionProvider
    readonly clock: Clock
    readonly service: WalletRegistrationService
  },
): void {
  const preHandler = authSessionPreHandler({
    provider: options.sessionProvider,
    clock: options.clock,
  })

  app.post("/v1/wallets/init", { preHandler }, async (request, reply) => {
    const parsed = WalletInitRequestSchema.safeParse(request.body)
    if (!parsed.success) {
      return sendError(reply, 400, validationCode(parsed.error), "Request payload is invalid")
    }
    const session = requireAuthSession(request)
    try {
      return reply.code(200).send(await options.service.init(session.userId, parsed.data))
    } catch (error) {
      return handleWalletRegistrationRouteError(error, reply, request.log)
    }
  })

  app.post("/v1/webauthn/registration/verify", { preHandler }, async (request, reply) => {
    const ownership = RegistrationVerifyOwnershipSchema.safeParse(request.body)
    if (!ownership.success) {
      return sendError(reply, 400, validationCode(ownership.error), "Request payload is invalid")
    }
    const session = requireAuthSession(request)
    try {
      await options.service.requireOwnedInitializingWallet(session.userId, ownership.data.walletId)
    } catch (error) {
      return handleWalletRegistrationRouteError(error, reply, request.log)
    }

    const parsed = RegistrationVerifyRequestSchema.safeParse(request.body)
    if (!parsed.success) {
      return sendError(reply, 400, validationCode(parsed.error), "Request payload is invalid")
    }
    try {
      return reply.code(200).send(await options.service.verify(session.userId, parsed.data))
    } catch (error) {
      return handleWalletRegistrationRouteError(error, reply, request.log)
    }
  })
}

function validationCode(error: z.ZodError): string {
  for (const issue of error.issues) {
    if (issue.message.startsWith("forbidden_server_secret")) return "forbidden_server_secret"
    if (issue.message.startsWith("non_plain_input")) return "non_plain_input"
    if (issue.message.startsWith("request_too_complex")) return "request_too_complex"
  }
  return "invalid_api_payload"
}

function handleWalletRegistrationRouteError(
  error: unknown,
  reply: FastifyReply,
  log: FastifyBaseLogger,
): FastifyReply {
  if (error instanceof WalletRegistrationError) {
    switch (error.code) {
      case "wallet_not_found":
      case "wallet_not_initializing":
        return sendError(reply, 404, "wallet_not_found", "Wallet was not found")
      case "prf_not_observed":
        return sendError(reply, 400, error.code, error.message)
      case "wallet_id_collision":
      case "registration_challenge_collision":
      case "credential_id_collision":
        return sendError(reply, 409, error.code, error.message)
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
        return sendError(reply, 409, error.code, error.message)
      case "challenge_user_mismatch":
        return sendError(reply, 404, "wallet_not_found", "Wallet was not found")
      case "challenge_ttl_invalid":
      case "challenge_id_collision":
        return sendError(reply, 409, error.code, error.message)
      default:
        return assertNever(error.code)
    }
  }
  if (error instanceof WebAuthnVerificationError) {
    switch (error.code) {
      case "registration_response_invalid":
      case "registration_invalid":
        return sendError(reply, 400, error.code, error.message)
      case "assertion_response_invalid":
      case "assertion_invalid":
      case "sign_count_clone_suspected":
        return sendError(reply, 400, error.code, error.message)
      default:
        return assertNever(error.code)
    }
  }
  log.error({ err: error }, "wallet_registration.unexpected_error")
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
  throw new TypeError(`Unexpected wallet registration route state: ${JSON.stringify(value)}`)
}
