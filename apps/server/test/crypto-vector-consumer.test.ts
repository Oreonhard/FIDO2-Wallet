import { Buffer } from "node:buffer"
import { createHash, timingSafeEqual, webcrypto } from "node:crypto"
import { readdirSync, readFileSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, it, vi } from "vitest"

// allow: SIZE_OK - the required cross-runtime oracle must remain in this single test-only file.
import {
  createDekWrappingAad,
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
} from "../../../packages/protocol/src/index.ts"

const WORKSPACE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..")
const FIXTURE_PATHS = {
  canonical: resolve(WORKSPACE_ROOT, "packages/protocol/fixtures/wallet-crypto-v1.json"),
  ios: resolve(WORKSPACE_ROOT, "apps/ios/PRFWalletTests/Resources/wallet-crypto-v1.json"),
  android: resolve(WORKSPACE_ROOT, "apps/android/src/test/resources/wallet-crypto-v1.json"),
} as const
const fixtureBytes = readFileSync(FIXTURE_PATHS.canonical)
const fixture = WalletCryptoVectorFixtureSchema.parse(JSON.parse(fixtureBytes.toString("utf8")))
const subtle = webcrypto.subtle

function bytes(encoded: Parameters<typeof decodeBase64UrlToBytes>[0]): Uint8Array {
  return decodeBase64UrlToBytes(encoded)
}

function oracleBytes(encoded: string): Uint8Array {
  return Uint8Array.from(Buffer.from(encoded, "base64url"))
}

function utf8(value: string): Uint8Array {
  return Uint8Array.from(Buffer.from(value, "utf8"))
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.byteLength === right.byteLength && timingSafeEqual(left, right)
}

function tamperedBytes(value: Uint8Array): Uint8Array {
  const first = value.at(0)
  if (first === undefined) throw new RangeError("cannot tamper empty test bytes")
  const tampered = Uint8Array.from(value)
  tampered.set([first ^ 1], 0)
  return tampered
}

async function digest(...values: readonly Uint8Array[]): Promise<Uint8Array> {
  const joined = Buffer.concat(values.map((value) => Buffer.from(value)))
  return new Uint8Array(await subtle.digest("SHA-256", joined))
}

async function deriveOracleKek(
  prfOutput: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
): Promise<Uint8Array> {
  const material = await subtle.importKey("raw", Uint8Array.from(prfOutput), "HKDF", false, [
    "deriveBits",
  ])
  return new Uint8Array(
    await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: Uint8Array.from(salt),
        info: Uint8Array.from(info),
      },
      material,
      256,
    ),
  )
}

async function encryptOracle(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: string,
): Promise<Uint8Array> {
  const cryptoKey = await subtle.importKey("raw", Uint8Array.from(key), "AES-GCM", false, [
    "encrypt",
  ])
  return new Uint8Array(
    await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: Uint8Array.from(nonce),
        additionalData: Uint8Array.from(utf8(aad)),
        tagLength: 128,
      },
      cryptoKey,
      Uint8Array.from(plaintext),
    ),
  )
}

function walletAad(walletVersion = fixture.inputs.wallet_version) {
  return createWalletBlobAad({
    purpose: "wallet-blob",
    rp_id: fixture.inputs.rp_id,
    user_id: fixture.inputs.user_id,
    wallet_id: fixture.inputs.wallet_id,
    wallet_version: walletVersion,
    blob_version: fixture.inputs.blob_version,
    dek_id: fixture.inputs.dek_id,
    aead_alg: "AES-GCM-256",
  })
}

function wrappingAad(prfInputHash = fixture.expected.prf_input_hash) {
  return createDekWrappingAad({
    purpose: "wallet-dek-wrap",
    rp_id: fixture.inputs.rp_id,
    user_id: fixture.inputs.user_id,
    wallet_id: fixture.inputs.wallet_id,
    credential_id: fixture.inputs.credential_id,
    prf_input_hash: prfInputHash,
    wrapping_version: fixture.inputs.wrapping_version,
    wrapping_alg: "AES-GCM-256",
    kdf_alg: "HKDF-SHA256",
    kdf_info_hash: fixture.expected.kdf_info_hash,
    dek_id: fixture.inputs.dek_id,
  })
}

function prfInput(serverRandom = bytes(fixture.inputs.server_random)): Uint8Array {
  return derivePrfInput({
    rpId: fixture.inputs.rp_id,
    walletId: fixture.inputs.wallet_id,
    credentialId: fixture.inputs.credential_id,
    wrappingVersion: fixture.inputs.wrapping_version,
    clientRandom: bytes(fixture.inputs.client_random),
    serverRandom,
  })
}

function kek(prfOutput = bytes(fixture.inputs.prf_output)) {
  return deriveWalletKek({
    prfOutput,
    rpId: fixture.inputs.rp_id,
    userId: fixture.inputs.user_id,
    walletId: fixture.inputs.wallet_id,
    credentialId: fixture.inputs.credential_id,
    wrappingVersion: fixture.inputs.wrapping_version,
  })
}

describe("server crypto vector consumer", () => {
  it("Given the canonical fixture When the server parses it Then malformed data and native copy drift are observable", () => {
    // Given
    const malformed = {
      ...fixture,
      inputs: { ...fixture.inputs, wrap_nonce: "AA" },
    }
    const canonicalHash = createHash("sha256").update(fixtureBytes).digest()

    // When
    const malformedResult = WalletCryptoVectorFixtureSchema.safeParse(malformed)
    const iosHash = createHash("sha256").update(readFileSync(FIXTURE_PATHS.ios)).digest()
    const androidHash = createHash("sha256").update(readFileSync(FIXTURE_PATHS.android)).digest()

    // Then
    expect(fixture.fixture_version).toBe(1)
    expect(malformedResult.success).toBe(false)
    expect(sameBytes(canonicalHash, iosHash)).toBe(true)
    expect(sameBytes(canonicalHash, androidHash)).toBe(true)
  })

  it("Given parsed PRF material When the exported derivation API runs Then Node WebCrypto independently matches every derived byte", async () => {
    // Given
    const actualPrfInput = prfInput()
    const oraclePrfInput = await digest(
      utf8(
        `wallet-prf-input:v1${fixture.inputs.rp_id}${fixture.inputs.wallet_id}${fixture.inputs.credential_id}${fixture.inputs.wrapping_version}`,
      ),
      oracleBytes(fixture.inputs.client_random),
      oracleBytes(fixture.inputs.server_random),
    )
    const actualPrfHash = sha256(actualPrfInput)
    const actualKek = kek()
    const oracleSalt = await digest(
      utf8(
        `wallet-kek-hkdf-salt:v1${fixture.inputs.rp_id}${fixture.inputs.user_id}${fixture.inputs.wallet_id}`,
      ),
    )
    const oracleInfo = utf8(
      `wallet-kek:v1${fixture.inputs.rp_id}${fixture.inputs.user_id}${fixture.inputs.wallet_id}${fixture.inputs.credential_id}${fixture.inputs.wrapping_version}`,
    )
    const oracleKek = await deriveOracleKek(
      oracleBytes(fixture.inputs.prf_output),
      oracleSalt,
      oracleInfo,
    )

    // When
    const checks = [
      sameBytes(actualPrfInput, oraclePrfInput),
      sameBytes(actualPrfHash, await digest(oraclePrfInput)),
      sameBytes(actualKek.salt, oracleSalt),
      actualKek.info === Buffer.from(oracleInfo).toString("utf8"),
      sameBytes(actualKek.infoHash, await digest(oracleInfo)),
      sameBytes(actualKek.kek, oracleKek),
      sameBytes(actualPrfInput, oracleBytes(fixture.expected.prf_input)),
      sameBytes(actualPrfHash, oracleBytes(fixture.expected.prf_input_hash)),
      sameBytes(actualKek.salt, oracleBytes(fixture.expected.hkdf_salt)),
      sameBytes(actualKek.infoHash, oracleBytes(fixture.expected.kdf_info_hash)),
      sameBytes(actualKek.kek, oracleBytes(fixture.expected.kek)),
    ]

    // Then
    expect(checks).toEqual(Array.from({ length: checks.length }, () => true))
  })

  it("Given parsed wallet material When AAD encryption and wrapping run Then exported and WebCrypto outputs match", async () => {
    // Given
    const blobAad = walletAad()
    const dekAad = wrappingAad()
    const walletDek = bytes(fixture.inputs.wallet_dek)
    const walletPlaintext = bytes(fixture.inputs.wallet_plaintext)
    const derivedKek = kek().kek

    // When
    const encrypted = encryptWalletBlob({
      key: walletDek,
      nonce: bytes(fixture.inputs.blob_nonce),
      plaintext: walletPlaintext,
      aad: blobAad,
    })
    const wrapped = wrapWalletDek({
      kek: derivedKek,
      nonce: bytes(fixture.inputs.wrap_nonce),
      walletDek,
      aad: dekAad,
    })
    const oracleEncrypted = await encryptOracle(
      oracleBytes(fixture.inputs.wallet_dek),
      oracleBytes(fixture.inputs.blob_nonce),
      oracleBytes(fixture.inputs.wallet_plaintext),
      blobAad.canonical,
    )
    const oracleWrapped = await encryptOracle(
      oracleBytes(fixture.expected.kek),
      oracleBytes(fixture.inputs.wrap_nonce),
      oracleBytes(fixture.inputs.wallet_dek),
      dekAad.canonical,
    )

    // Then
    expect(blobAad.canonical).toBe(fixture.expected.wallet_blob_aad)
    expect(dekAad.canonical).toBe(fixture.expected.dek_wrapping_aad)
    expect([
      sameBytes(blobAad.hash, await digest(utf8(blobAad.canonical))),
      sameBytes(dekAad.hash, await digest(utf8(dekAad.canonical))),
      sameBytes(blobAad.hash, oracleBytes(fixture.expected.wallet_blob_aad_hash)),
      sameBytes(dekAad.hash, oracleBytes(fixture.expected.dek_wrapping_aad_hash)),
      sameBytes(encrypted, oracleEncrypted),
      sameBytes(wrapped, oracleWrapped),
      sameBytes(encrypted, oracleBytes(fixture.expected.encrypted_wallet_blob)),
      sameBytes(wrapped, oracleBytes(fixture.expected.wrapped_dek)),
      sameBytes(
        decryptWalletBlob({
          key: walletDek,
          nonce: bytes(fixture.inputs.blob_nonce),
          ciphertext: encrypted,
          aad: blobAad,
        }),
        walletPlaintext,
      ),
      sameBytes(
        unwrapWalletDek({
          kek: derivedKek,
          nonce: bytes(fixture.inputs.wrap_nonce),
          wrappedDek: wrapped,
          aad: dekAad,
          expectedWrappingVersion: fixture.inputs.wrapping_version,
        }),
        walletDek,
      ),
    ]).toEqual(Array.from({ length: 10 }, () => true))
  })

  it("Given copied ciphertext When AAD or PRF binding is changed Then authentication fails", async () => {
    // Given
    const walletDek = bytes(fixture.inputs.wallet_dek)
    const derivedKek = kek().kek
    const wrongPrfOutput = tamperedBytes(bytes(fixture.inputs.prf_output))
    const wrongServerRandom = tamperedBytes(bytes(fixture.inputs.server_random))
    const wrongPrfHash = encodeBytesToBase64Url(await digest(prfInput(wrongServerRandom)))

    // When
    const wrongBlobAad = () =>
      decryptWalletBlob({
        key: walletDek,
        nonce: bytes(fixture.inputs.blob_nonce),
        ciphertext: bytes(fixture.expected.encrypted_wallet_blob),
        aad: walletAad(fixture.inputs.wallet_version + 1),
      })
    const wrongKek = () =>
      unwrapWalletDek({
        kek: kek(wrongPrfOutput).kek,
        nonce: bytes(fixture.inputs.wrap_nonce),
        wrappedDek: bytes(fixture.expected.wrapped_dek),
        aad: wrappingAad(),
        expectedWrappingVersion: fixture.inputs.wrapping_version,
      })
    const wrongPrfInput = () =>
      unwrapWalletDek({
        kek: derivedKek,
        nonce: bytes(fixture.inputs.wrap_nonce),
        wrappedDek: bytes(fixture.expected.wrapped_dek),
        aad: wrappingAad(wrongPrfHash),
        expectedWrappingVersion: fixture.inputs.wrapping_version,
      })

    // Then
    expect(wrongBlobAad).toThrowError(expect.objectContaining({ code: "authentication_failed" }))
    expect(wrongKek).toThrowError(expect.objectContaining({ code: "authentication_failed" }))
    expect(wrongPrfInput).toThrowError(expect.objectContaining({ code: "authentication_failed" }))
  })

  it("Given deterministic fixture secrets When server runtime code and crypto calls are inspected Then no secret is configured or printed", () => {
    // Given
    const sourceRoot = resolve(WORKSPACE_ROOT, "apps/server/src")
    const runtimeSource = readdirSync(sourceRoot, { encoding: "utf8", recursive: true })
      .filter((path) => path.endsWith(".ts"))
      .map((path) => readFileSync(resolve(sourceRoot, path), "utf8"))
      .join("\n")
    const deterministicValues = [
      fixture.inputs.client_random,
      fixture.inputs.server_random,
      fixture.inputs.prf_output,
      fixture.inputs.wallet_dek,
      fixture.inputs.wallet_plaintext,
      fixture.inputs.blob_nonce,
      fixture.inputs.wrap_nonce,
      fixture.expected.prf_input,
      fixture.expected.hkdf_salt,
      fixture.expected.kek,
      fixture.expected.encrypted_wallet_blob,
      fixture.expected.wrapped_dek,
    ]
    const outputSpies = (["debug", "error", "info", "log", "warn"] as const).map((level) =>
      vi.spyOn(console, level).mockImplementation(() => undefined),
    )

    // When
    let printedCalls = 0
    try {
      prfInput()
      const derivedKek = kek().kek
      encryptWalletBlob({
        key: bytes(fixture.inputs.wallet_dek),
        nonce: bytes(fixture.inputs.blob_nonce),
        plaintext: bytes(fixture.inputs.wallet_plaintext),
        aad: walletAad(),
      })
      wrapWalletDek({
        kek: derivedKek,
        nonce: bytes(fixture.inputs.wrap_nonce),
        walletDek: bytes(fixture.inputs.wallet_dek),
        aad: wrappingAad(),
      })
    } finally {
      printedCalls = outputSpies.reduce((count, spy) => count + spy.mock.calls.length, 0)
      for (const spy of outputSpies) spy.mockRestore()
    }

    // Then
    expect(deterministicValues.some((value) => runtimeSource.includes(value))).toBe(false)
    expect(printedCalls).toBe(0)
  })
})
