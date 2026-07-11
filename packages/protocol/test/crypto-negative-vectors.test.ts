import { describe, expect, it } from "vitest"
import rawFixture from "../fixtures/wallet-crypto-v1.json" with { type: "json" }
import {
  createDekWrappingAad,
  createWalletBlobAad,
  decodeBase64UrlToBytes,
  decryptWalletBlob,
  derivePrfInput,
  deriveWalletKek,
  encodeBytesToBase64Url,
  sha256,
  unwrapWalletDek,
  WalletCryptoVectorFixtureSchema,
  WrappingVersionSchema,
  wrapWalletDek,
} from "../src/index.ts"

const fixture = WalletCryptoVectorFixtureSchema.parse(rawFixture)

function correctKek(): Uint8Array {
  return deriveWalletKek({
    prfOutput: decodeBase64UrlToBytes(fixture.inputs.prf_output),
    rpId: fixture.inputs.rp_id,
    userId: fixture.inputs.user_id,
    walletId: fixture.inputs.wallet_id,
    credentialId: fixture.inputs.credential_id,
    wrappingVersion: fixture.inputs.wrapping_version,
  }).kek
}

function correctWrappingAad() {
  return createDekWrappingAad({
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
}

describe("crypto-negative-vectors", () => {
  it("Given malformed or extended fixture input When parsed Then the strict boundary rejects it", () => {
    const malformedNonce = {
      ...rawFixture,
      inputs: { ...rawFixture.inputs, blob_nonce: "***" },
    }
    const extendedFixture = { ...rawFixture, unexpected_secret_material: true }

    expect(WalletCryptoVectorFixtureSchema.safeParse(malformedNonce).success).toBe(false)
    expect(WalletCryptoVectorFixtureSchema.safeParse(extendedFixture).success).toBe(false)
  })

  it("Given a different PRF input binding When the stored DEK is unwrapped Then authentication fails", () => {
    const wrongClientRandom = Uint8Array.from(decodeBase64UrlToBytes(fixture.inputs.client_random))
    wrongClientRandom[0] = (wrongClientRandom[0] ?? 0) ^ 1
    const wrongPrfInput = derivePrfInput({
      rpId: fixture.inputs.rp_id,
      walletId: fixture.inputs.wallet_id,
      credentialId: fixture.inputs.credential_id,
      wrappingVersion: fixture.inputs.wrapping_version,
      clientRandom: wrongClientRandom,
      serverRandom: decodeBase64UrlToBytes(fixture.inputs.server_random),
    })
    const wrongAad = createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: fixture.inputs.rp_id,
      user_id: fixture.inputs.user_id,
      wallet_id: fixture.inputs.wallet_id,
      credential_id: fixture.inputs.credential_id,
      prf_input_hash: encodeBytesToBase64Url(sha256(wrongPrfInput)),
      wrapping_version: fixture.inputs.wrapping_version,
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_info_hash: fixture.expected.kdf_info_hash,
      dek_id: fixture.inputs.dek_id,
    })

    expect(() =>
      unwrapWalletDek({
        kek: correctKek(),
        nonce: decodeBase64UrlToBytes(fixture.inputs.wrap_nonce),
        wrappedDek: decodeBase64UrlToBytes(fixture.expected.wrapped_dek),
        aad: wrongAad,
        expectedWrappingVersion: fixture.inputs.wrapping_version,
      }),
    ).toThrowError(expect.objectContaining({ code: "authentication_failed" }))
  })

  it("Given a different PRF result When the stored DEK is unwrapped Then the wrong KEK fails authentication", () => {
    const wrongPrfOutput = Uint8Array.from(decodeBase64UrlToBytes(fixture.inputs.prf_output))
    wrongPrfOutput[0] = (wrongPrfOutput[0] ?? 0) ^ 1
    const wrongKek = deriveWalletKek({
      prfOutput: wrongPrfOutput,
      rpId: fixture.inputs.rp_id,
      userId: fixture.inputs.user_id,
      walletId: fixture.inputs.wallet_id,
      credentialId: fixture.inputs.credential_id,
      wrappingVersion: fixture.inputs.wrapping_version,
    }).kek

    expect(() =>
      unwrapWalletDek({
        kek: wrongKek,
        nonce: decodeBase64UrlToBytes(fixture.inputs.wrap_nonce),
        wrappedDek: decodeBase64UrlToBytes(fixture.expected.wrapped_dek),
        aad: correctWrappingAad(),
        expectedWrappingVersion: fixture.inputs.wrapping_version,
      }),
    ).toThrowError(expect.objectContaining({ code: "authentication_failed" }))
  })

  it("Given tampered wallet AAD When ciphertext is decrypted Then authentication fails", () => {
    const wrongAad = createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: fixture.inputs.rp_id,
      user_id: fixture.inputs.user_id,
      wallet_id: fixture.inputs.wallet_id,
      wallet_version: fixture.inputs.wallet_version + 1,
      blob_version: fixture.inputs.blob_version,
      dek_id: fixture.inputs.dek_id,
      aead_alg: "AES-GCM-256",
    })

    expect(() =>
      decryptWalletBlob({
        key: decodeBase64UrlToBytes(fixture.inputs.wallet_dek),
        nonce: decodeBase64UrlToBytes(fixture.inputs.blob_nonce),
        ciphertext: decodeBase64UrlToBytes(fixture.expected.encrypted_wallet_blob),
        aad: wrongAad,
      }),
    ).toThrowError(expect.objectContaining({ code: "authentication_failed" }))
  })

  it("Given an eleven-byte nonce When ciphertext is decrypted Then nonce validation fails before AES-GCM", () => {
    const nonce = decodeBase64UrlToBytes(fixture.inputs.blob_nonce).subarray(0, 11)

    expect(() =>
      decryptWalletBlob({
        key: decodeBase64UrlToBytes(fixture.inputs.wallet_dek),
        nonce,
        ciphertext: decodeBase64UrlToBytes(fixture.expected.encrypted_wallet_blob),
        aad: createWalletBlobAad({
          purpose: "wallet-blob",
          rp_id: fixture.inputs.rp_id,
          user_id: fixture.inputs.user_id,
          wallet_id: fixture.inputs.wallet_id,
          wallet_version: fixture.inputs.wallet_version,
          blob_version: fixture.inputs.blob_version,
          dek_id: fixture.inputs.dek_id,
          aead_alg: "AES-GCM-256",
        }),
      }),
    ).toThrowError(expect.objectContaining({ code: "invalid_nonce_length" }))
  })

  it("Given a different twelve-byte nonce When ciphertext is decrypted Then authentication fails", () => {
    const nonce = Uint8Array.from(decodeBase64UrlToBytes(fixture.inputs.blob_nonce))
    nonce[0] = (nonce[0] ?? 0) ^ 1

    expect(() =>
      decryptWalletBlob({
        key: decodeBase64UrlToBytes(fixture.inputs.wallet_dek),
        nonce,
        ciphertext: decodeBase64UrlToBytes(fixture.expected.encrypted_wallet_blob),
        aad: createWalletBlobAad({
          purpose: "wallet-blob",
          rp_id: fixture.inputs.rp_id,
          user_id: fixture.inputs.user_id,
          wallet_id: fixture.inputs.wallet_id,
          wallet_version: fixture.inputs.wallet_version,
          blob_version: fixture.inputs.blob_version,
          dek_id: fixture.inputs.dek_id,
          aead_alg: "AES-GCM-256",
        }),
      }),
    ).toThrowError(expect.objectContaining({ code: "authentication_failed" }))
  })

  it("Given a stale expected wrapping version When the DEK is unwrapped Then version mismatch is explicit", () => {
    expect(() =>
      unwrapWalletDek({
        kek: correctKek(),
        nonce: decodeBase64UrlToBytes(fixture.inputs.wrap_nonce),
        wrappedDek: decodeBase64UrlToBytes(fixture.expected.wrapped_dek),
        aad: correctWrappingAad(),
        expectedWrappingVersion: WrappingVersionSchema.parse(fixture.inputs.wrapping_version + 1),
      }),
    ).toThrowError(expect.objectContaining({ code: "wrapping_version_mismatch" }))
  })

  it("Given a non-256-bit wallet DEK When wrapping is attempted Then DEK length validation fails", () => {
    expect(() =>
      wrapWalletDek({
        kek: correctKek(),
        nonce: decodeBase64UrlToBytes(fixture.inputs.wrap_nonce),
        walletDek: decodeBase64UrlToBytes(fixture.inputs.wallet_dek).subarray(0, 31),
        aad: correctWrappingAad(),
      }),
    ).toThrowError(expect.objectContaining({ code: "invalid_wallet_dek_length" }))
  })

  it("Given a truncated wrapped DEK When unwrapping is attempted Then ciphertext length validation fails", () => {
    expect(() =>
      unwrapWalletDek({
        kek: correctKek(),
        nonce: decodeBase64UrlToBytes(fixture.inputs.wrap_nonce),
        wrappedDek: decodeBase64UrlToBytes(fixture.expected.wrapped_dek).subarray(0, 47),
        aad: correctWrappingAad(),
        expectedWrappingVersion: fixture.inputs.wrapping_version,
      }),
    ).toThrowError(expect.objectContaining({ code: "invalid_wrapped_dek_length" }))
  })
})
