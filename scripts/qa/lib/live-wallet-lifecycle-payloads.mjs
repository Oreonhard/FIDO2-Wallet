import { randomBytes } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"
import { expectedPrfInput } from "../../../apps/server/src/wallet-completion/material.ts"
import {
  createDekWrappingAad,
  createRecoveryKekMetadata,
  createRecoveryWrappingAad,
  createWalletBlobAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../packages/protocol/src/index.ts"
import { assertMaterial, metadata } from "./live-wallet-lifecycle-material.mjs"
import {
  pairingComplete,
  pairingCreate,
  pairingDekTransfer,
  pairingJoin,
} from "./live-wallet-lifecycle-pairing-payloads.mjs"

const USER_ID = "user_todo8"
const RP_ID = "wallet.example.test"
const DEK_ID = "dek_todo8"
const ROTATED_DEK_ID = "dek_todo8_rotated"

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

function walletAad({ walletId, walletVersion, blobVersion, dekId }) {
  return encodeBytesToBase64Url(
    createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: RP_ID,
      user_id: USER_ID,
      wallet_id: walletId,
      wallet_version: walletVersion,
      blob_version: blobVersion,
      dek_id: dekId,
      aead_alg: "AES-GCM-256",
    }).hash,
  )
}

function keyWrapping({ walletId, credentialId, dekId, wrappingVersion, prfInput: givenPrfInput }) {
  const prfInput =
    givenPrfInput ??
    expectedPrfInput({ userId: USER_ID, walletId, credentialId, wrappingVersion, rpId: RP_ID })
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

function recoveryKekMetadata(walletId, wrappingVersion) {
  return createRecoveryKekMetadata({ rpId: RP_ID, userId: USER_ID, walletId, wrappingVersion })
}

function recoveryWrapping(walletId, output) {
  const metadata = recoveryKekMetadata(walletId, 1)
  const wrapping = {
    recoveryKeyId: "recovery_key_todo8",
    recoveryMethodType: "random_code",
    walletVersion: 1,
    dekId: DEK_ID,
    kdfAlg: "HKDF-SHA256",
    kdfSalt: metadata.kdfSalt,
    kdfInfo: metadata.kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion: 1,
    wrappedDEK: opaque(48),
    wrappedDEKNonce: opaque(12),
  }
  writeJson(output, { ...wrapping, wrappedDEKAad: recoveryWrappingAad(wrapping, walletId) })
}

function walletComplete(walletId, credentialId, prfInput, output) {
  const walletVersion = 1
  const blobVersion = 1
  writeJson(output, {
    walletVersion,
    blobVersion,
    dekId: DEK_ID,
    aeadAlg: "AES-GCM-256",
    encryptedWalletBlob: opaque(96),
    encryptedBlobNonce: opaque(12),
    encryptedBlobAad: walletAad({ walletId, walletVersion, blobVersion, dekId: DEK_ID }),
    keyWrapping: keyWrapping({
      walletId,
      credentialId,
      walletVersion,
      dekId: DEK_ID,
      wrappingVersion: 1,
      prfInput,
    }),
  })
}

function recoveryComplete(registrationPath, walletId, credentialId, output) {
  const registration = readJson(registrationPath)
  writeJson(output, {
    expectedWalletVersion: 1,
    deviceName: "Recovery MacBook",
    registrationResponse: registration.registrationResponse,
    clientObservedPrfEnabled: true,
    keyWrapping: keyWrapping({
      walletId,
      credentialId,
      walletVersion: 1,
      dekId: DEK_ID,
      wrappingVersion: 1,
    }),
  })
}

function rotateRecoveryWrapping(wrapping, walletVersion, walletId) {
  const metadata = recoveryKekMetadata(walletId, wrapping.wrappingVersion)
  const rotated = {
    ...wrapping,
    walletVersion,
    dekId: ROTATED_DEK_ID,
    kdfSalt: metadata.kdfSalt,
    kdfInfo: metadata.kdfInfo,
    wrappingVersion: 1,
    wrappedDEK: opaque(48),
    wrappedDEKNonce: opaque(12),
  }
  return {
    ...rotated,
    wrappedDEKAad: recoveryWrappingAad(rotated, walletId),
  }
}

function recoveryWrappingAad(wrapping, walletId) {
  const metadata = recoveryKekMetadata(walletId, wrapping.wrappingVersion)
  return encodeBytesToBase64Url(
    createRecoveryWrappingAad({
      purpose: "wallet-recovery-dek-wrap",
      rp_id: RP_ID,
      user_id: USER_ID,
      wallet_id: walletId,
      recovery_key_id: wrapping.recoveryKeyId,
      recovery_method_type: wrapping.recoveryMethodType,
      wallet_version: wrapping.walletVersion,
      wrapping_version: wrapping.wrappingVersion,
      wrapping_alg: wrapping.wrappingAlg,
      kdf_alg: wrapping.kdfAlg,
      kdf_salt_hash: metadata.kdfSalt,
      kdf_info_hash: metadata.kdfInfoHash,
      dek_id: wrapping.dekId,
    }).hash,
  )
}

function rotationComplete(optionsPath, output) {
  const options = readJson(optionsPath)
  const walletVersion = options.currentWalletVersion + 1
  const credentialId = options.activeCredentials[0]?.id
  if (typeof credentialId !== "string") throw new Error("missing active credential")
  writeJson(output, {
    expectedWalletVersion: options.currentWalletVersion,
    walletVersion,
    blobVersion: 2,
    dekId: ROTATED_DEK_ID,
    aeadAlg: "AES-GCM-256",
    encryptedWalletBlob: opaque(96),
    encryptedBlobNonce: opaque(12),
    encryptedBlobAad: walletAad({
      walletId: options.walletId,
      walletVersion,
      blobVersion: 2,
      dekId: ROTATED_DEK_ID,
    }),
    activeKeyWrappings: [
      keyWrapping({
        walletId: options.walletId,
        credentialId,
        walletVersion,
        dekId: ROTATED_DEK_ID,
        wrappingVersion: 1,
      }),
    ],
    activeRecoveryWrappings: options.recoveryWrappings.map((wrapping) =>
      rotateRecoveryWrapping(wrapping, walletVersion, options.walletId),
    ),
  })
}

const [command, ...args] = process.argv.slice(2)
switch (command) {
  case "assert-material":
    assertMaterial(args[0], args[1], args[2])
    break
  case "metadata":
    metadata(args[0], args[1])
    break
  case "pairing-complete":
    pairingComplete(args[0], args[1], args[2], args[3])
    break
  case "pairing-create":
    pairingCreate(args[0], args[1], args[2])
    break
  case "pairing-dek-transfer":
    pairingDekTransfer(args[0], args[1], args[2])
    break
  case "pairing-join":
    pairingJoin(args[0], args[1])
    break
  case "recovery-complete":
    recoveryComplete(args[0], args[1], args[2], args[3])
    break
  case "recovery-wrapping":
    recoveryWrapping(args[0], args[1])
    break
  case "rotation-complete":
    rotationComplete(args[0], args[1])
    break
  case "wallet-complete":
    walletComplete(args[0], args[1], args[2], args[3])
    break
  default:
    throw new TypeError(`unknown lifecycle payload command: ${command}`)
}
