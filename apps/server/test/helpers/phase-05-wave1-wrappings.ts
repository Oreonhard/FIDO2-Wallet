import { Buffer } from "node:buffer"
import { WrappingVersionSchema } from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createRecoveryWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { expectedPrfInput, walletKekInfo } from "../../src/wallet-completion/material.ts"
import {
  CIPHERTEXT,
  DEK,
  NEW_CREDENTIAL,
  NONCE,
  RP_ID,
  USER,
  WALLET,
} from "./phase-05-wave1-constants.ts"

export function recoveryWrapping(walletVersion: number) {
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const kdfSalt = encodeBytesToBase64Url(
    sha256(Buffer.from(`wallet-recovery-kek-salt:v1${RP_ID}${USER}${WALLET}`)),
  )
  const kdfInfo = `wallet-recovery:v1:${RP_ID}:${USER}:${WALLET}:${wrappingVersion}`
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo)))
  return {
    recoveryKeyId: "recovery_wave1",
    recoveryMethodType: "random_code",
    walletVersion,
    dekId: DEK,
    kdfAlg: "HKDF-SHA256",
    kdfSalt,
    kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: CIPHERTEXT,
    wrappedDEKNonce: NONCE,
    wrappedDEKAad: encodeBytesToBase64Url(
      createRecoveryWrappingAad({
        purpose: "wallet-recovery-dek-wrap",
        rp_id: RP_ID,
        user_id: USER,
        wallet_id: WALLET,
        recovery_key_id: "recovery_wave1",
        recovery_method_type: "random_code",
        wallet_version: walletVersion,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_salt_hash: kdfSalt,
        kdf_info_hash: kdfInfoHash,
        dek_id: DEK,
      }).hash,
    ),
  } as const
}

export function keyWrapping() {
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const prfInput = expectedPrfInput({
    userId: USER,
    walletId: WALLET,
    credentialId: NEW_CREDENTIAL,
    wrappingVersion,
    rpId: RP_ID,
  })
  const kdfInfo = walletKekInfo({
    rpId: RP_ID,
    userId: USER,
    walletId: WALLET,
    credentialId: NEW_CREDENTIAL,
    wrappingVersion,
  })
  const prfInputHash = encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url")))
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8")))
  return {
    credentialId: NEW_CREDENTIAL,
    prfInput,
    kdfAlg: "HKDF-SHA256",
    kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: CIPHERTEXT,
    wrappedDEKNonce: NONCE,
    wrappedDEKAad: encodeBytesToBase64Url(
      createDekWrappingAad({
        purpose: "wallet-dek-wrap",
        rp_id: RP_ID,
        user_id: USER,
        wallet_id: WALLET,
        credential_id: NEW_CREDENTIAL,
        prf_input_hash: prfInputHash,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_info_hash: kdfInfoHash,
        dek_id: DEK,
      }).hash,
    ),
  } as const
}

export function rotatedRecoveryWrapping() {
  const walletVersion = 3
  const kdfInfo = "wallet-recovery:v1:wave1"
  const kdfSalt = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8")))
  const kdfSaltHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfSalt, "base64url")))
  return {
    recoveryKeyId: "recovery_wave1",
    recoveryMethodType: "random_code",
    walletVersion,
    dekId: DEK,
    kdfAlg: "HKDF-SHA256",
    kdfSalt,
    kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: CIPHERTEXT,
    wrappedDEKNonce: NONCE,
    wrappedDEKAad: encodeBytesToBase64Url(
      createRecoveryWrappingAad({
        purpose: "wallet-recovery-dek-wrap",
        rp_id: RP_ID,
        user_id: USER,
        wallet_id: WALLET,
        recovery_key_id: "recovery_wave1",
        recovery_method_type: "random_code",
        wallet_version: walletVersion,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_salt_hash: kdfSaltHash,
        kdf_info_hash: kdfInfoHash,
        dek_id: DEK,
      }).hash,
    ),
  } as const
}
