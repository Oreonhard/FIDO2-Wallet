import type { FastifyInstance, FastifyReply, FastifyRequest, preHandlerHookHandler } from "fastify"
import type { Clock } from "../time.ts"
import type { AuthSession, AuthSessionProvider } from "./auth-session-provider.ts"

const BEARER_PATTERN = /^Bearer ([A-Za-z0-9._~-]{32,512})$/u

declare module "fastify" {
  interface FastifyRequest {
    authSession: AuthSession | null
  }
}

export function installAuthSessionRequestDecoration(app: FastifyInstance): void {
  app.decorateRequest("authSession", null)
}

export function authSessionPreHandler(_options: {
  readonly provider: AuthSessionProvider
  readonly clock: Clock
}): preHandlerHookHandler {
  const options = _options
  return async (request, reply) => {
    const authorization = request.headers.authorization
    if (authorization === undefined) {
      await reply.code(401).send({
        error: { code: "auth_bearer_required", message: "Bearer authentication is required" },
      })
      return
    }

    const match = BEARER_PATTERN.exec(authorization)
    const token = match?.[1]
    if (token === undefined) {
      await reply.code(401).send({
        error: { code: "auth_bearer_malformed", message: "Bearer authentication is malformed" },
      })
      return
    }

    const result = await options.provider.resolveSession(token, options.clock.nowMs())
    switch (result.kind) {
      case "authenticated":
        request.authSession = result.session
        return
      case "expired":
        await reply.code(401).send({
          error: { code: "auth_session_expired", message: "Authentication session has expired" },
        })
        return
      case "revoked":
        await reply.code(401).send({
          error: { code: "auth_session_revoked", message: "Authentication session was revoked" },
        })
        return
      case "invalid":
        await reply.code(401).send({
          error: { code: "auth_session_invalid", message: "Authentication session is invalid" },
        })
        return
      default:
        await rejectUnexpectedSessionResult(result, reply)
        return
    }
  }
}

export class AuthSessionRequiredError extends Error {
  readonly name = "AuthSessionRequiredError"

  constructor() {
    super("Authenticated session was not installed on the request")
  }
}

export function requireAuthSession(request: FastifyRequest): AuthSession {
  if (request.authSession === null) throw new AuthSessionRequiredError()
  return request.authSession
}

async function rejectUnexpectedSessionResult(_result: never, reply: FastifyReply): Promise<void> {
  await reply.code(401).send({
    error: { code: "auth_session_invalid", message: "Authentication session is invalid" },
  })
}
