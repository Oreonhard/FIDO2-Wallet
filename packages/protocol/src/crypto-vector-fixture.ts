import { z } from "zod"
import { base64UrlByteLengthSchema } from "./base64url.ts"
import { CanonicalJsonStringSchema } from "./canonical-json.ts"
import {
  CredentialIdSchema,
  DekIdSchema,
  UserIdSchema,
  WalletIdSchema,
  WrappingVersionSchema,
} from "./ids.ts"
import {
  AesGcmNonceBase64UrlSchema,
  KdfInfoSchema,
  NonEmptyBase64UrlSchema,
  RpIdSchema,
  Sha256Base64UrlSchema,
  strictObject,
} from "./schema-primitives.ts"

const CombinedCiphertextSchema = base64UrlByteLengthSchema({ kind: "min", bytes: 16 })
const WrappedDekSchema = base64UrlByteLengthSchema({ kind: "exact", bytes: 48 })

const CryptoVectorSemanticsSchema = strictObject({
  text_encoding: z.literal("UTF-8"),
  binary_encoding: z.literal("base64url-no-pad"),
  prf_input: z.literal(
    "SHA-256(UTF8(wallet-prf-input:v1 || rp_id || wallet_id || credential_id || decimal(wrapping_version)) || client_random || server_random)",
  ),
  hkdf_salt: z.literal("SHA-256(UTF8(wallet-kek-hkdf-salt:v1 || rp_id || user_id || wallet_id))"),
  hkdf_info: z.literal(
    "UTF8(wallet-kek:v1 || rp_id || user_id || wallet_id || credential_id || decimal(wrapping_version))",
  ),
  aes_gcm_layout: z.literal("ciphertext||tag"),
  aes_gcm_tag_bytes: z.literal(16),
  nonce_bytes: z.literal(12),
})

const CryptoVectorInputsSchema = strictObject({
  rp_id: RpIdSchema,
  user_id: UserIdSchema,
  wallet_id: WalletIdSchema,
  credential_id: CredentialIdSchema,
  wrapping_version: WrappingVersionSchema,
  wallet_version: z.number().int().positive(),
  blob_version: z.number().int().positive(),
  dek_id: DekIdSchema,
  client_random: Sha256Base64UrlSchema,
  server_random: Sha256Base64UrlSchema,
  prf_output: Sha256Base64UrlSchema,
  wallet_dek: Sha256Base64UrlSchema,
  wallet_plaintext: NonEmptyBase64UrlSchema,
  blob_nonce: AesGcmNonceBase64UrlSchema,
  wrap_nonce: AesGcmNonceBase64UrlSchema,
})

const CryptoVectorExpectedSchema = strictObject({
  prf_input: Sha256Base64UrlSchema,
  prf_input_hash: Sha256Base64UrlSchema,
  hkdf_salt: Sha256Base64UrlSchema,
  kdf_info: KdfInfoSchema,
  kdf_info_hash: Sha256Base64UrlSchema,
  kek: Sha256Base64UrlSchema,
  wallet_blob_aad: CanonicalJsonStringSchema,
  wallet_blob_aad_hash: Sha256Base64UrlSchema,
  encrypted_wallet_blob: CombinedCiphertextSchema,
  dek_wrapping_aad: CanonicalJsonStringSchema,
  dek_wrapping_aad_hash: Sha256Base64UrlSchema,
  wrapped_dek: WrappedDekSchema,
})

export const WalletCryptoVectorFixtureSchema = strictObject({
  fixture_version: z.literal(1),
  semantics: CryptoVectorSemanticsSchema,
  inputs: CryptoVectorInputsSchema,
  expected: CryptoVectorExpectedSchema,
})

export type WalletCryptoVectorFixture = z.infer<typeof WalletCryptoVectorFixtureSchema>
