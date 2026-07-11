import { Buffer } from "node:buffer"
import { randomBytes } from "node:crypto"
import type { UserId } from "../../../../packages/protocol/src/ids.ts"
import { hashSessionToken } from "./session-token-hash.ts"

export type AuthSession = {
  readonly id: string
  readonly userId: UserId
  readonly expiresAtMs: number
}

export type IssuedAuthSession = AuthSession & {
  readonly token: string
}

export type ResolveAuthSessionResult =
  | { readonly kind: "authenticated"; readonly session: AuthSession }
  | { readonly kind: "expired" }
  | { readonly kind: "revoked" }
  | { readonly kind: "invalid" }

export interface AuthSessionProvider {
  resolveSession(token: string, nowMs: number): Promise<ResolveAuthSessionResult>
}

export interface DevAuthSessionIssuer {
  issueDevSession(input: {
    readonly userId: UserId
    readonly expiresAtMs: number
  }): Promise<IssuedAuthSession>
}

export class InMemoryAuthSessionProvider implements AuthSessionProvider, DevAuthSessionIssuer {
  readonly #sessionsByTokenHash = new Map<string, AuthSession>()

  async resolveSession(token: string, nowMs: number): Promise<ResolveAuthSessionResult> {
    const session = this.#sessionsByTokenHash.get(this.#hashToken(token))
    if (session === undefined) return { kind: "invalid" }
    if (session.expiresAtMs <= nowMs) return { kind: "expired" }
    return { kind: "authenticated", session }
  }

  async issueDevSession(input: {
    readonly userId: UserId
    readonly expiresAtMs: number
  }): Promise<IssuedAuthSession> {
    const token = randomBytes(32).toString("base64url")
    const session = {
      id: `session_${randomBytes(16).toString("base64url")}`,
      userId: input.userId,
      expiresAtMs: input.expiresAtMs,
    }
    this.#sessionsByTokenHash.set(this.#hashToken(token), session)
    return { ...session, token }
  }

  #hashToken(token: string): string {
    return Buffer.from(hashSessionToken(token)).toString("hex")
  }
}
