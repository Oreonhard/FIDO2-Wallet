import { createHash, randomBytes } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"
import { expectedPrfInput } from "../../../apps/server/src/wallet-completion/material.ts"
import {
  canonicalizeJson,
  createDekWrappingAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../packages/protocol/src/index.ts"

const USER_ID = "user_todo8"
const RP_ID = "wallet.example.test"
const DEK_ID = "dek_todo8"

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"))
}

function writeJson(path, value) {
  writeFileSync(path, `${JSON.stringify(value)}\n`)
}

function opaque(bytes) {
  return randomBytes(bytes).toString("base64url")
}

function sha256Base64UrlBytes(value) {
  return encodeBytesToBase64Url(sha256(value))
}

function hashJson(value) {
  return encodeBytesToBase64Url(createHash("sha256").update(canonicalizeJson(value)).digest())
}

function keyWrapping({ walletId, credentialId, dekId, wrappingVersion }) {
  const prfInput = expectedPrfInput({
    userId: USER_ID,
    walletId,
    credentialId,
    wrappingVersion,
    rpId: RP_ID,
  })
  const kdfInfo = [
    "wallet-kek:v1",
    RP_ID,
    USER_ID,
    walletId,
    credentialId,
    String(wrappingVersion),
  ].join("")
  const prfInputHash = sha256Base64UrlBytes(Buffer.from(prfInput, "base64url"))
  const kdfInfoHash = sha256Base64UrlBytes(Buffer.from(kdfInfo, "utf8"))
  return {
    credentialId,
    prfInput,
    kdfAlg: "HKDF-SHA256",
    kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: opaque(48),
    wrappedDEKNonce: opaque(12),
    wrappedDEKAad: encodeBytesToBase64Url(
      createDekWrappingAad({
        purpose: "wallet-dek-wrap",
        rp_id: RP_ID,
        user_id: USER_ID,
        wallet_id: walletId,
        credential_id: credentialId,
        prf_input_hash: prfInputHash,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_info_hash: kdfInfoHash,
        dek_id: dekId,
      }).hash,
    ),
  }
}

function unlockChallengeId(walletId, challenge) {
  const digest = createHash("sha256")
    .update(walletId)
    .update("\0")
    .update(challenge)
    .digest("base64url")
  return `challenge_unlock_${digest}`
}

export function pairingCreate(assertionPath, walletId, output) {
  const assertion = readJson(assertionPath)
  const clientData = JSON.parse(
    Buffer.from(assertion.assertionResponse.response.clientDataJSON, "base64url"),
  )
  writeJson(output, {
    d1DeviceName: "Primary iPhone",
    d1EphemeralPublicKey: opaque(32),
    recentAssertion: {
      challengeId: unlockChallengeId(walletId, clientData.challenge),
      credentialId: assertion.credentialId,
      assertionResponse: assertion.assertionResponse,
    },
  })
}

export function pairingJoin(sessionId, output) {
  writeJson(output, {
    sessionId,
    d2DeviceName: "Recovered MacBook",
    d2EphemeralPublicKey: opaque(32),
  })
}

export function pairingDekTransfer(joinResponsePath, newCredentialId, output) {
  const joined = readJson(joinResponsePath)
  const transferTranscript = { ...joined.preRegistrationTranscript, newCredentialId }
  const encryptedDekPayload = opaque(48)
  writeJson(output, {
    sessionId: transferTranscript.sessionId,
    transferTranscript,
    transferTranscriptHash: hashJson(transferTranscript),
    encryptedDekPayload,
    encryptedDekPayloadNonce: opaque(12),
    encryptedDekPayloadAad: hashJson(transferTranscript),
    encryptedDekPayloadHash: sha256Base64UrlBytes(Buffer.from(encryptedDekPayload, "base64url")),
  })
}

export function pairingComplete(transferPath, walletId, credentialId, output) {
  const transfer = readJson(transferPath)
  writeJson(output, {
    sessionId: transfer.sessionId,
    transferTranscriptHash: transfer.transferTranscriptHash,
    keyWrapping: keyWrapping({
      walletId,
      credentialId,
      walletVersion: transfer.transferTranscript.walletVersion,
      dekId: DEK_ID,
      wrappingVersion: 2,
    }),
  })
}
