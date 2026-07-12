import { createHash, webcrypto } from "node:crypto"
import {
  type Base64UrlString,
  decodeBase64UrlToBytes,
  encodeBytesToBase64Url,
} from "../../../../packages/protocol/src/base64url.ts"
import { canonicalizeJson } from "../../../../packages/protocol/src/canonical-json.ts"
import { PairingCryptoError } from "./errors.ts"
import type { PairingTransferTranscript } from "./schema-types.ts"
import { PairingTransferTranscriptSchema } from "./schema-types.ts"

const SAS_DIGITS = 1_000_000
const HKDF_BITS = 256
const SAS_BITS = 32
const LABEL_AES = new TextEncoder().encode("wallet-pairing:dek-transfer:v1")
const LABEL_SAS = new TextEncoder().encode("wallet-pairing:sas:v1")

type GeneratedCryptoKeyPair = {
  readonly publicKey: CryptoKey
  readonly privateKey: CryptoKey
}

export type PairingKeyPair = {
  readonly publicKey: Base64UrlString
  readonly privateKey: CryptoKey
}

export type PairingEncryptedDek = {
  readonly encryptedDekPayload: Base64UrlString
  readonly encryptedDekPayloadNonce: Base64UrlString
  readonly encryptedDekPayloadAad: Base64UrlString
}

export async function generatePairingKeyPair(): Promise<PairingKeyPair> {
  const keyPair: CryptoKey | GeneratedCryptoKeyPair = await webcrypto.subtle.generateKey(
    { name: "X25519" },
    true,
    ["deriveBits"],
  )
  if (!isCryptoKeyPair(keyPair)) throw new TypeError("pairing_key_pair_generation_failed")
  return {
    publicKey: encodeBytesToBase64Url(
      new Uint8Array(await webcrypto.subtle.exportKey("raw", keyPair.publicKey)),
    ),
    privateKey: keyPair.privateKey,
  }
}

export function canonicalTranscriptHash(value: PairingTransferTranscript): Base64UrlString {
  return sha256Base64Url(canonicalizeJson(PairingTransferTranscriptSchema.parse(value)))
}

export function pairingTransferAad(value: PairingTransferTranscript): Base64UrlString {
  return sha256Base64Url(canonicalizeJson(PairingTransferTranscriptSchema.parse(value)))
}

export async function derivePairingSas(input: {
  readonly privateKey: CryptoKey
  readonly peerPublicKey: Base64UrlString
  readonly transcriptHash: Base64UrlString
}): Promise<string> {
  const bits = new Uint8Array(await deriveHkdfBits(input, LABEL_SAS, SAS_BITS))
  const code =
    ((bits[0] ?? 0) << 24) | ((bits[1] ?? 0) << 16) | ((bits[2] ?? 0) << 8) | (bits[3] ?? 0)
  return String((code >>> 0) % SAS_DIGITS).padStart(6, "0")
}

export async function encryptPairingDek(input: {
  readonly privateKey: CryptoKey
  readonly peerPublicKey: Base64UrlString
  readonly transferTranscript: PairingTransferTranscript
  readonly nonce: Uint8Array
  readonly walletDek: Uint8Array
}): Promise<PairingEncryptedDek> {
  const transcriptHash = canonicalTranscriptHash(input.transferTranscript)
  const key = await deriveAesKey({
    privateKey: input.privateKey,
    peerPublicKey: input.peerPublicKey,
    transcriptHash,
  })
  const aad = canonicalTransferBytes(input.transferTranscript)
  const encrypted = await webcrypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: bufferSource(input.nonce),
      additionalData: bufferSource(aad),
      tagLength: 128,
    },
    key,
    bufferSource(input.walletDek),
  )
  return {
    encryptedDekPayload: encodeBytesToBase64Url(new Uint8Array(encrypted)),
    encryptedDekPayloadNonce: encodeBytesToBase64Url(input.nonce),
    encryptedDekPayloadAad: pairingTransferAad(input.transferTranscript),
  }
}

export async function decryptPairingDek(input: {
  readonly privateKey: CryptoKey
  readonly peerPublicKey: Base64UrlString
  readonly transferTranscript: PairingTransferTranscript
  readonly encryptedDekPayload: Base64UrlString
  readonly nonce: Base64UrlString
}): Promise<Uint8Array> {
  const transcriptHash = canonicalTranscriptHash(input.transferTranscript)
  const key = await deriveAesKey({
    privateKey: input.privateKey,
    peerPublicKey: input.peerPublicKey,
    transcriptHash,
  })
  try {
    const decrypted = await webcrypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: bufferSource(decodeBase64UrlToBytes(input.nonce)),
        additionalData: bufferSource(canonicalTransferBytes(input.transferTranscript)),
        tagLength: 128,
      },
      key,
      bufferSource(decodeBase64UrlToBytes(input.encryptedDekPayload)),
    )
    return new Uint8Array(decrypted)
  } catch (error) {
    if (error instanceof DOMException)
      throw new PairingCryptoError("pairing_dek_authentication_failed", { cause: error })
    throw error
  }
}

async function deriveAesKey(input: {
  readonly privateKey: CryptoKey
  readonly peerPublicKey: Base64UrlString
  readonly transcriptHash: Base64UrlString
}): Promise<CryptoKey> {
  const bits = await deriveHkdfBits(input, LABEL_AES, HKDF_BITS)
  return webcrypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"])
}

async function deriveHkdfBits(
  input: {
    readonly privateKey: CryptoKey
    readonly peerPublicKey: Base64UrlString
    readonly transcriptHash: Base64UrlString
  },
  info: Uint8Array,
  length: number,
): Promise<ArrayBuffer> {
  const shared = await webcrypto.subtle.deriveBits(
    { name: "X25519", public: await importPeerPublicKey(input.peerPublicKey) },
    input.privateKey,
    HKDF_BITS,
  )
  const key = await webcrypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"])
  return webcrypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: bufferSource(decodeBase64UrlToBytes(input.transcriptHash)),
      info: bufferSource(info),
    },
    key,
    length,
  )
}

async function importPeerPublicKey(publicKey: Base64UrlString): Promise<CryptoKey> {
  return webcrypto.subtle.importKey(
    "raw",
    bufferSource(decodeBase64UrlToBytes(publicKey)),
    { name: "X25519" },
    false,
    [],
  )
}

function canonicalTransferBytes(value: PairingTransferTranscript): Uint8Array {
  return new TextEncoder().encode(canonicalizeJson(PairingTransferTranscriptSchema.parse(value)))
}

function sha256Base64Url(value: string): Base64UrlString {
  return encodeBytesToBase64Url(createHash("sha256").update(value).digest())
}

function isCryptoKeyPair(
  value: CryptoKey | GeneratedCryptoKeyPair,
): value is GeneratedCryptoKeyPair {
  return "publicKey" in value && "privateKey" in value
}

function bufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(bytes)
}
