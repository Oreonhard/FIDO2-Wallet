import type { FastifyInstance } from "fastify"
import { z } from "zod"
import { UserIdSchema } from "../../../../packages/protocol/src/ids.ts"
import type { DevAuthSessionIssuer } from "../auth/auth-session-provider.ts"
import type { ServerMode } from "../server.ts"
import type { Clock } from "../time.ts"

const DevSessionRequestSchema = z.strictObject({
  userId: UserIdSchema,
  ttlSeconds: z.number().int().min(1).max(3_600),
})

export function registerDevSessionsRoute(
  app: FastifyInstance,
  options: {
    readonly mode: ServerMode
    readonly issuer: DevAuthSessionIssuer
    readonly clock: Clock
  },
): void {
  if (options.mode === "production") return

  app.post("/v1/dev/sessions", async (request, reply) => {
    const parsed = DevSessionRequestSchema.safeParse(request.body)
    if (!parsed.success) {
      return reply.code(400).send({
        error: {
          code: "dev_session_request_invalid",
          message: "Development session request is invalid",
        },
      })
    }

    const issued = await options.issuer.issueDevSession({
      userId: parsed.data.userId,
      expiresAtMs: options.clock.nowMs() + parsed.data.ttlSeconds * 1_000,
    })
    return reply.code(201).send({
      token: issued.token,
      userId: issued.userId,
      expiresAt: new Date(issued.expiresAtMs).toISOString(),
    })
  })
}
