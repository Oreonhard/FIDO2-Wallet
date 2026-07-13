import { encodeBytesToBase64Url } from "./base64url.ts"
import { sha256 } from "./crypto-vectors.ts"
import type { UserId, WalletId, WrappingVersion } from "./ids.ts"
import { Sha256Base64UrlSchema } from "./schema-primitives.ts"

const RECOVERY_KEK_SALT_LABEL = "wallet-recovery-kek-salt:v1"
const RECOVERY_KEK_INFO_LABEL = "wallet-recovery:v1"
const UTF8 = new TextEncoder()

export type RecoveryKekMetadata = {
  readonly kdfSalt: ReturnType<typeof Sha256Base64UrlSchema.parse>
  readonly kdfInfo: string
  readonly kdfInfoHash: ReturnType<typeof Sha256Base64UrlSchema.parse>
}

export function createRecoveryKekMetadata(input: {
  readonly rpId: string
  readonly userId: UserId
  readonly walletId: WalletId
  readonly wrappingVersion: WrappingVersion
}): RecoveryKekMetadata {
  const kdfSalt = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(
      sha256(
        UTF8.encode(`${RECOVERY_KEK_SALT_LABEL}${input.rpId}${input.userId}${input.walletId}`),
      ),
    ),
  )
  const kdfInfo = [
    RECOVERY_KEK_INFO_LABEL,
    input.rpId,
    input.userId,
    input.walletId,
    input.wrappingVersion.toString(10),
  ].join(":")
  return {
    kdfSalt,
    kdfInfo,
    kdfInfoHash: Sha256Base64UrlSchema.parse(encodeBytesToBase64Url(sha256(UTF8.encode(kdfInfo)))),
  }
}
