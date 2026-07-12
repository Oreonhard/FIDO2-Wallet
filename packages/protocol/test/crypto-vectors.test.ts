import { describe, expect, it } from "vitest"
import rawFixture from "../fixtures/wallet-crypto-v1.json" with { type: "json" }
import {
  createDekWrappingAad,
  createRecoveryKekMetadata,
  createRecoveryWrappingAad,
  createWalletBlobAad,
  decodeBase64UrlToBytes,
  decryptWalletBlob,
  derivePrfInput,
  deriveWalletKek,
  encodeBytesToBase64Url,
  encryptWalletBlob,
  sha256,
  unwrapWalletDek,
  WalletCryptoVectorFixtureSchema,
  wrapWalletDek,
} from "../src/index.ts"

const fixture = WalletCryptoVectorFixtureSchema.parse(rawFixture)

describe("crypto-vectors", () => {
  it("Given the cross-runtime fixture When parsed Then encodings and nonce sizes are explicit", () => {
    expect(fixture.semantics).toEqual({
      text_encoding: "UTF-8",
      binary_encoding: "base64url-no-pad",
      prf_input:
        "SHA-256(UTF8(wallet-prf-input:v1 || rp_id || wallet_id || credential_id || decimal(wrapping_version)) || client_random || server_random)",
      hkdf_salt: "SHA-256(UTF8(wallet-kek-hkdf-salt:v1 || rp_id || user_id || wallet_id))",
      hkdf_info:
        "UTF8(wallet-kek:v1 || rp_id || user_id || wallet_id || credential_id || decimal(wrapping_version))",
      aes_gcm_layout: "ciphertext||tag",
      aes_gcm_tag_bytes: 16,
      nonce_bytes: 12,
    })
    expect(decodeBase64UrlToBytes(fixture.inputs.blob_nonce)).toHaveLength(12)
    expect(decodeBase64UrlToBytes(fixture.inputs.wrap_nonce)).toHaveLength(12)
  })

  it("Given fixed client and server randoms When the PRF context is derived Then SHA-256 matches the independent vector", () => {
    const prfInput = derivePrfInput({
      rpId: fixture.inputs.rp_id,
      walletId: fixture.inputs.wallet_id,
      credentialId: fixture.inputs.credential_id,
      wrappingVersion: fixture.inputs.wrapping_version,
      clientRandom: decodeBase64UrlToBytes(fixture.inputs.client_random),
      serverRandom: decodeBase64UrlToBytes(fixture.inputs.server_random),
    })

    expect(encodeBytesToBase64Url(prfInput)).toBe(fixture.expected.prf_input)
    expect(encodeBytesToBase64Url(sha256(prfInput))).toBe(fixture.expected.prf_input_hash)
  })

  it("Given the local PRF output When HKDF-SHA256 derives the KEK Then salt info hash and key match the vector", () => {
    const derived = deriveWalletKek({
      prfOutput: decodeBase64UrlToBytes(fixture.inputs.prf_output),
      rpId: fixture.inputs.rp_id,
      userId: fixture.inputs.user_id,
      walletId: fixture.inputs.wallet_id,
      credentialId: fixture.inputs.credential_id,
      wrappingVersion: fixture.inputs.wrapping_version,
    })

    expect(encodeBytesToBase64Url(derived.salt)).toBe(fixture.expected.hkdf_salt)
    expect(derived.info).toBe(fixture.expected.kdf_info)
    expect(encodeBytesToBase64Url(derived.infoHash)).toBe(fixture.expected.kdf_info_hash)
    expect(encodeBytesToBase64Url(derived.kek)).toBe(fixture.expected.kek)
  })

  it("Given wallet and wrapping metadata When AAD is canonicalized Then bytes and SHA-256 hashes match the vector", () => {
    const walletAad = createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: fixture.inputs.rp_id,
      user_id: fixture.inputs.user_id,
      wallet_id: fixture.inputs.wallet_id,
      wallet_version: fixture.inputs.wallet_version,
      blob_version: fixture.inputs.blob_version,
      dek_id: fixture.inputs.dek_id,
      aead_alg: "AES-GCM-256",
    })
    const wrappingAad = createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: fixture.inputs.rp_id,
      user_id: fixture.inputs.user_id,
      wallet_id: fixture.inputs.wallet_id,
      credential_id: fixture.inputs.credential_id,
      prf_input_hash: fixture.expected.prf_input_hash,
      wrapping_version: fixture.inputs.wrapping_version,
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_info_hash: fixture.expected.kdf_info_hash,
      dek_id: fixture.inputs.dek_id,
    })

    expect(walletAad.canonical).toBe(fixture.expected.wallet_blob_aad)
    expect(encodeBytesToBase64Url(walletAad.hash)).toBe(fixture.expected.wallet_blob_aad_hash)
    expect(wrappingAad.canonical).toBe(fixture.expected.dek_wrapping_aad)
    expect(encodeBytesToBase64Url(wrappingAad.hash)).toBe(fixture.expected.dek_wrapping_aad_hash)
  })

  it("Given recovery wrapping metadata When AAD is canonicalized Then public recovery fields are bound", () => {
    const metadata = createRecoveryKekMetadata({
      rpId: fixture.inputs.rp_id,
      userId: fixture.inputs.user_id,
      walletId: fixture.inputs.wallet_id,
      wrappingVersion: fixture.inputs.wrapping_version,
    })
    const aad = createRecoveryWrappingAad({
      purpose: "wallet-recovery-dek-wrap",
      rp_id: fixture.inputs.rp_id,
      user_id: fixture.inputs.user_id,
      wallet_id: fixture.inputs.wallet_id,
      recovery_key_id: "recovery_primary",
      recovery_method_type: "random_code",
      wallet_version: fixture.inputs.wallet_version,
      wrapping_version: fixture.inputs.wrapping_version,
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_salt_hash: metadata.kdfSalt,
      kdf_info_hash: metadata.kdfInfoHash,
      dek_id: fixture.inputs.dek_id,
    })

    expect(metadata).toEqual({
      kdfSalt: "eTUu60xHWkIYBRXq1Z7uEPxYBYq_vzB_lZm6i2_iwj4",
      kdfInfo: "wallet-recovery:v1:wallet.example.com:user_vector_01:wallet_vector_01:7",
      kdfInfoHash: "D_a_N86j0r73gO829EhX45xmNUmeH5BAACTRYtHPVzw",
    })
    expect(encodeBytesToBase64Url(aad.hash)).toBe("0FyRiIYf-GDwUqi2tPorUgoctyliTHGMAQXixM11n9c")
  })

  it("Given a caller-provided DEK and nonce When the wallet blob is encrypted and decrypted Then ciphertext and plaintext match", () => {
    const aad = createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: fixture.inputs.rp_id,
      user_id: fixture.inputs.user_id,
      wallet_id: fixture.inputs.wallet_id,
      wallet_version: fixture.inputs.wallet_version,
      blob_version: fixture.inputs.blob_version,
      dek_id: fixture.inputs.dek_id,
      aead_alg: "AES-GCM-256",
    })
    const key = decodeBase64UrlToBytes(fixture.inputs.wallet_dek)
    const nonce = decodeBase64UrlToBytes(fixture.inputs.blob_nonce)
    const plaintext = decodeBase64UrlToBytes(fixture.inputs.wallet_plaintext)

    const encrypted = encryptWalletBlob({ key, nonce, plaintext, aad })
    const decrypted = decryptWalletBlob({ key, nonce, ciphertext: encrypted, aad })

    expect(encodeBytesToBase64Url(encrypted)).toBe(fixture.expected.encrypted_wallet_blob)
    expect(decrypted).toEqual(plaintext)
  })

  it("Given a caller-provided KEK and nonce When the DEK is wrapped and unwrapped Then bytes match the vector", () => {
    const aad = createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: fixture.inputs.rp_id,
      user_id: fixture.inputs.user_id,
      wallet_id: fixture.inputs.wallet_id,
      credential_id: fixture.inputs.credential_id,
      prf_input_hash: fixture.expected.prf_input_hash,
      wrapping_version: fixture.inputs.wrapping_version,
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_info_hash: fixture.expected.kdf_info_hash,
      dek_id: fixture.inputs.dek_id,
    })
    const kek = decodeBase64UrlToBytes(fixture.expected.kek)
    const nonce = decodeBase64UrlToBytes(fixture.inputs.wrap_nonce)
    const walletDek = decodeBase64UrlToBytes(fixture.inputs.wallet_dek)

    const wrapped = wrapWalletDek({ kek, nonce, walletDek, aad })
    const unwrapped = unwrapWalletDek({
      kek,
      nonce,
      wrappedDek: wrapped,
      aad,
      expectedWrappingVersion: fixture.inputs.wrapping_version,
    })

    expect(encodeBytesToBase64Url(wrapped)).toBe(fixture.expected.wrapped_dek)
    expect(unwrapped).toEqual(walletDek)
  })
})
