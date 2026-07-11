import type { AuthSessionsRepository } from "../repositories/auth-sessions-repository.ts"
import type { AuthSessionProvider, ResolveAuthSessionResult } from "./auth-session-provider.ts"
import { hashSessionToken } from "./session-token-hash.ts"

export class PostgresAuthSessionProvider implements AuthSessionProvider {
  readonly #repository: AuthSessionsRepository

  constructor(repository: AuthSessionsRepository) {
    this.#repository = repository
  }

  async resolveSession(token: string, nowMs: number): Promise<ResolveAuthSessionResult> {
    const result = await this.#repository.resolve(hashSessionToken(token), new Date(nowMs))
    switch (result.kind) {
      case "authenticated":
        return {
          kind: "authenticated",
          session: {
            id: result.session.id,
            userId: result.session.userId,
            expiresAtMs: result.session.expiresAt.getTime(),
          },
        }
      case "expired":
        return { kind: "expired" }
      case "revoked":
        return { kind: "revoked" }
      case "invalid":
        return { kind: "invalid" }
      default:
        return assertNever(result)
    }
  }
}

function assertNever(_value: never): never {
  throw new TypeError("Unexpected stored auth session result")
}
