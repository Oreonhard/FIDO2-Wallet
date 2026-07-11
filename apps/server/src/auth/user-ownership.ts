import type { UserId } from "../../../../packages/protocol/src/ids.ts"
import type { AuthSession } from "./auth-session-provider.ts"

export type UserOwnershipResult =
  | { readonly allowed: true; readonly userId: UserId }
  | { readonly allowed: false; readonly code: "user_ownership_denied" }

export function userOwnership(session: AuthSession, resourceUserId: UserId): UserOwnershipResult {
  if (session.userId === resourceUserId) return { allowed: true, userId: session.userId }
  return { allowed: false, code: "user_ownership_denied" }
}
