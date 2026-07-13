import { z } from "zod"
import {
  CredentialIdSchema,
  DekIdSchema,
  RecoveryKeyIdSchema,
  UserIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "./ids.ts"
import {
  AeadAlgSchema,
  AesGcmNonceBase64UrlSchema,
  EncryptedWalletBlobSchema,
  KdfAlgSchema,
  KdfInfoSchema,
  RpIdSchema,
  Sha256Base64UrlSchema,
  strictObject,
  WrappedKeyMaterialSchema,
} from "./schema-primitives.ts"

export const WalletBlobAadSchema = strictObject({
  purpose: z.literal("wallet-blob"),
  rp_id: RpIdSchema,
  user_id: UserIdSchema,
  wallet_id: WalletIdSchema,
  wallet_version: z.number().int().positive(),
  blob_version: z.number().int().positive(),
  dek_id: DekIdSchema,
  aead_alg: AeadAlgSchema,
})

export const DekWrappingAadSchema = strictObject({
  purpose: z.literal("wallet-dek-wrap"),
  rp_id: RpIdSchema,
  user_id: UserIdSchema,
  wallet_id: WalletIdSchema,
  credential_id: CredentialIdSchema,
  prf_input_hash: Sha256Base64UrlSchema,
  wrapping_version: WrappingVersionSchema,
  wrapping_alg: AeadAlgSchema,
  kdf_alg: KdfAlgSchema,
  kdf_info_hash: Sha256Base64UrlSchema,
  dek_id: DekIdSchema,
})

export const RecoveryWrappingAadSchema = strictObject({
  purpose: z.literal("wallet-recovery-dek-wrap"),
  rp_id: RpIdSchema,
  user_id: UserIdSchema,
  wallet_id: WalletIdSchema,
  recovery_key_id: RecoveryKeyIdSchema,
  recovery_method_type: z.literal("random_code"),
  wallet_version: z.number().int().positive(),
  wrapping_version: WrappingVersionSchema,
  wrapping_alg: AeadAlgSchema,
  kdf_alg: KdfAlgSchema,
  kdf_salt_hash: Sha256Base64UrlSchema.describe(
    "Base64url of the canonical SHA-256-derived recovery HKDF salt; do not hash it again",
  ),
  kdf_info_hash: Sha256Base64UrlSchema,
  dek_id: DekIdSchema,
})

export const CredentialDescriptorSchema = strictObject({
  type: z.literal("public-key"),
  id: CredentialIdSchema,
})

export const KeyWrappingSchema = strictObject({
  credentialId: CredentialIdSchema,
  prfInput: Sha256Base64UrlSchema,
  kdfAlg: KdfAlgSchema,
  kdfInfo: KdfInfoSchema,
  wrappingAlg: AeadAlgSchema,
  wrappingVersion: WrappingVersionSchema,
  wrappedDEK: WrappedKeyMaterialSchema,
  wrappedDEKNonce: AesGcmNonceBase64UrlSchema,
  wrappedDEKAad: Sha256Base64UrlSchema,
})

export const WalletCiphertextSchema = {
  walletVersion: z.number().int().positive(),
  blobVersion: z.number().int().positive(),
  dekId: DekIdSchema,
  aeadAlg: AeadAlgSchema,
  encryptedWalletBlob: EncryptedWalletBlobSchema,
  encryptedBlobNonce: AesGcmNonceBase64UrlSchema,
  encryptedBlobAad: Sha256Base64UrlSchema,
} satisfies z.ZodRawShape

export const RecoveryWrappingShape = {
  recoveryKeyId: RecoveryKeyIdSchema,
  recoveryMethodType: z.literal("random_code"),
  walletVersion: z.number().int().positive(),
  dekId: DekIdSchema,
  kdfAlg: KdfAlgSchema,
  kdfSalt: Sha256Base64UrlSchema,
  kdfInfo: KdfInfoSchema,
  wrappingAlg: AeadAlgSchema,
  wrappingVersion: WrappingVersionSchema,
  wrappedDEK: WrappedKeyMaterialSchema,
  wrappedDEKNonce: AesGcmNonceBase64UrlSchema,
  wrappedDEKAad: Sha256Base64UrlSchema,
} satisfies z.ZodRawShape

export const RecoveryWrappingSchema = strictObject(RecoveryWrappingShape)
