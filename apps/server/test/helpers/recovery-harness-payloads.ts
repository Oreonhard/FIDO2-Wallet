import { createDecipheriv, randomBytes } from "node:crypto"
import {
  type RecoveryCompleteRequest,
  RecoveryCompleteRequestSchema,
  RecoveryWrappingsRequestSchema,
} from "../../../../packages/protocol/src/future-schemas.ts"
import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  type WalletId,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { expectedPrfInput } from "../../src/wallet-completion/material.ts"
import { RP_ID } from "./wallet-init-registration-fixture.ts"
import type { TestAuthenticator } from "./webauthn-fixture.ts"

const USER_ID = UserIdSchema.parse("user_alice")
const RECOVERED_CREDENTIAL_ID = CredentialIdSchema.parse("cred_recovered")
const RECOVERY_DEK_ID = DekIdSchema.parse("dek_todo8")
const WRAPPED_DEK = Buffer.concat([Buffer.alloc(32, 8), Buffer.alloc(16, 9)]).toString("base64url")
const WRAPPED_DEK_NONCE = Buffer.alloc(12, 7).toString("base64url")

export function recoveryWrappingPayload(walletId: WalletId) {
  return RecoveryWrappingsRequestSchema.parse({
    recoveryKeyId: "recovery_primary",
    recoveryMethodType: "random_code",
    walletVersion: 1,
    dekId: RECOVERY_DEK_ID,
    kdfAlg: "HKDF-SHA256",
    kdfSalt: Buffer.alloc(32, 4).toString("base64url"),
    kdfInfo: `wallet-recovery:v1:${RP_ID}:${USER_ID}:${walletId}:1`,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion: WrappingVersionSchema.parse(1),
    wrappedDEK: WRAPPED_DEK,
    wrappedDEKNonce: WRAPPED_DEK_NONCE,
    wrappedDEKAad: Buffer.alloc(32, 5).toString("base64url"),
  })
}

export function recoveryCompletePayload(
  walletId: WalletId,
  input: { readonly registrationChallenge: string; readonly newPasskey: TestAuthenticator },
): RecoveryCompleteRequest {
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const prfInput = expectedPrfInput({
    userId: USER_ID,
    walletId,
    credentialId: RECOVERED_CREDENTIAL_ID,
    wrappingVersion,
    rpId: RP_ID,
  })
  const kdfInfo = `wallet-kek:v1${RP_ID}${USER_ID}${walletId}${RECOVERED_CREDENTIAL_ID}${wrappingVersion}`
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo)))
  const prfInputHash = encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url")))
  const wrappedDEKAad = encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: RP_ID,
      user_id: USER_ID,
      wallet_id: walletId,
      credential_id: RECOVERED_CREDENTIAL_ID,
      prf_input_hash: prfInputHash,
      wrapping_version: wrappingVersion,
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_info_hash: kdfInfoHash,
      dek_id: RECOVERY_DEK_ID,
    }).hash,
  )
  return RecoveryCompleteRequestSchema.parse({
    expectedWalletVersion: 1,
    deviceName: "Recovered iPhone",
    registrationResponse: input.newPasskey.registrationResponse({
      challenge: input.registrationChallenge,
      origin: "https://wallet.example.test",
      clientExtensionResults: { prf: { enabled: true } },
    }),
    clientObservedPrfEnabled: true,
    keyWrapping: {
      credentialId: RECOVERED_CREDENTIAL_ID,
      prfInput,
      kdfAlg: "HKDF-SHA256",
      kdfInfo,
      wrappingAlg: "AES-GCM-256",
      wrappingVersion,
      wrappedDEK: WRAPPED_DEK,
      wrappedDEKNonce: WRAPPED_DEK_NONCE,
      wrappedDEKAad,
    },
  })
}

export async function localRecoveryUnwrapWithWrongKey(): Promise<void> {
  const decipher = createDecipheriv(
    "aes-256-gcm",
    randomBytes(32),
    Buffer.from(WRAPPED_DEK_NONCE, "base64url"),
  )
  decipher.setAAD(Buffer.from("recovery-aad"))
  decipher.setAuthTag(Buffer.from(WRAPPED_DEK, "base64url").subarray(32))
  try {
    decipher.update(Buffer.from(WRAPPED_DEK, "base64url").subarray(0, 32))
    decipher.final()
  } catch {
    throw new Error("authentication_failed")
  }
}
