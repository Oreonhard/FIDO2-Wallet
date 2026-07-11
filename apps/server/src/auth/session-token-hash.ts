import { createHash } from "node:crypto"

export function hashSessionToken(token: string): Uint8Array {
  return createHash("sha256").update(token, "utf8").digest()
}
