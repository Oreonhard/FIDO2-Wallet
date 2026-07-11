import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
} from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"

const B64_32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const B64_12 = "AAAAAAAAAAAAAAAA"
const B64_ONE = "AA"
const DEK_ID = "dek_todo8"
const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"
const USER_ID = "user_todo8"
const FORBIDDEN_SENTINEL = "RAW_FORBIDDEN_SENTINEL"

function clientData(type, challenge) {
  return Buffer.from(JSON.stringify({ type, challenge, origin: ORIGIN, crossOrigin: false }))
}

function byteString(value) {
  if (value.byteLength > 255) throw new RangeError("fixture byte string is too large")
  return value.byteLength < 24
    ? Buffer.concat([Buffer.from([0x40 + value.byteLength]), value])
    : Buffer.concat([Buffer.from([0x58, value.byteLength]), value])
}

function cosePublicKey(publicJwk) {
  const x = Buffer.from(publicJwk.x, "base64url")
  const y = Buffer.from(publicJwk.y, "base64url")
  return Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]),
    byteString(x),
    Buffer.from([0x22]),
    byteString(y),
  ])
}

function authenticatorData({ flags, signCount, attestedCredentialData }) {
  const counter = Buffer.alloc(4)
  counter.writeUInt32BE(signCount)
  return Buffer.concat([
    createHash("sha256").update(RP_ID).digest(),
    Buffer.from([flags]),
    counter,
    attestedCredentialData ?? Buffer.alloc(0),
  ])
}

function attestationObject(authData) {
  return Buffer.concat([
    Buffer.from([0xa3, 0x63]),
    Buffer.from("fmt"),
    Buffer.from([0x64]),
    Buffer.from("none"),
    Buffer.from([0x67]),
    Buffer.from("attStmt"),
    Buffer.from([0xa0, 0x68]),
    Buffer.from("authData"),
    byteString(authData),
  ])
}

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"))
}

function writeJson(path, value) {
  writeFileSync(path, `${JSON.stringify(value)}\n`)
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`
  return `{${Object.entries(value)
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJson(entry)}`)
    .join(",")}}`
}

function sha256Base64Url(value) {
  return createHash("sha256").update(value).digest("base64url")
}

function createState(path) {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  writeJson(path, {
    credentialId: randomBytes(16).toString("base64url"),
    privateJwk: privateKey.export({ format: "jwk" }),
    publicJwk: publicKey.export({ format: "jwk" }),
  })
}

function registration(statePath, initPath, outputPath) {
  const state = readJson(statePath)
  const init = readJson(initPath)
  const credentialId = Buffer.from(state.credentialId, "base64url")
  const credentialIdLength = Buffer.alloc(2)
  credentialIdLength.writeUInt16BE(credentialId.byteLength)
  const attestedCredentialData = Buffer.concat([
    Buffer.alloc(16),
    credentialIdLength,
    credentialId,
    cosePublicKey(state.publicJwk),
  ])
  const data = clientData("webauthn.create", init.registrationOptions.challenge)
  const authData = authenticatorData({ flags: 0x45, signCount: 0, attestedCredentialData })
  writeJson(outputPath, {
    walletId: init.walletId,
    deviceName: "iPhone 16 Pro",
    registrationResponse: {
      id: state.credentialId,
      rawId: state.credentialId,
      response: {
        clientDataJSON: data.toString("base64url"),
        attestationObject: attestationObject(authData).toString("base64url"),
      },
      clientExtensionResults: { prf: { enabled: true } },
      type: "public-key",
    },
    clientObservedPrfEnabled: true,
  })
}

function assertion(statePath, challenge, credentialId, outputPath) {
  const state = readJson(statePath)
  const privateKey = createPrivateKey({ key: state.privateJwk, format: "jwk" })
  createPublicKey(privateKey)
  const data = clientData("webauthn.get", challenge)
  const authData = authenticatorData({ flags: 0x05, signCount: 1 })
  const signedData = Buffer.concat([authData, createHash("sha256").update(data).digest()])
  writeJson(outputPath, {
    credentialId,
    assertionResponse: {
      id: state.credentialId,
      rawId: state.credentialId,
      response: {
        clientDataJSON: data.toString("base64url"),
        authenticatorData: authData.toString("base64url"),
        signature: sign("sha256", signedData, privateKey).toString("base64url"),
      },
      clientExtensionResults: {},
      type: "public-key",
    },
  })
}

function completeBody(walletId, credentialId, outputPath, forbidden, prfInput = B64_32) {
  const walletVersion = 1
  const blobVersion = 1
  const wrappingVersion = 1
  const kdfInfo = [
    "wallet-kek:v1",
    RP_ID,
    USER_ID,
    walletId,
    credentialId,
    String(wrappingVersion),
  ].join("")
  const prfInputHash = sha256Base64Url(Buffer.from(prfInput, "base64url"))
  const kdfInfoHash = sha256Base64Url(Buffer.from(kdfInfo, "utf8"))
  const encryptedBlobAad = sha256Base64Url(
    Buffer.from(
      canonicalJson({
        aead_alg: "AES-GCM-256",
        blob_version: blobVersion,
        dek_id: DEK_ID,
        purpose: "wallet-blob",
        rp_id: RP_ID,
        user_id: USER_ID,
        wallet_id: walletId,
        wallet_version: walletVersion,
      }),
      "utf8",
    ),
  )
  const wrappedDEKAad = sha256Base64Url(
    Buffer.from(
      canonicalJson({
        credential_id: credentialId,
        dek_id: DEK_ID,
        kdf_alg: "HKDF-SHA256",
        kdf_info_hash: kdfInfoHash,
        prf_input_hash: prfInputHash,
        purpose: "wallet-dek-wrap",
        rp_id: RP_ID,
        user_id: USER_ID,
        wallet_id: walletId,
        wrapping_alg: "AES-GCM-256",
        wrapping_version: wrappingVersion,
      }),
      "utf8",
    ),
  )
  const body = {
    walletVersion,
    blobVersion,
    dekId: DEK_ID,
    aeadAlg: "AES-GCM-256",
    encryptedWalletBlob: B64_ONE,
    encryptedBlobNonce: B64_12,
    encryptedBlobAad,
    keyWrapping: {
      credentialId,
      prfInput,
      kdfAlg: "HKDF-SHA256",
      kdfInfo,
      wrappingAlg: "AES-GCM-256",
      wrappingVersion,
      wrappedDEK: B64_ONE,
      wrappedDEKNonce: B64_12,
      wrappedDEKAad,
    },
  }
  if (forbidden !== undefined && forbidden !== "") {
    body.clientProbe = { [forbidden]: FORBIDDEN_SENTINEL }
  }
  writeJson(outputPath, body)
}

const [command, ...args] = process.argv.slice(2)
switch (command) {
  case "create-state":
    createState(args[0])
    break
  case "registration":
    registration(args[0], args[1], args[2])
    break
  case "assertion":
    assertion(args[0], args[1], args[2], args[3])
    break
  case "complete":
    completeBody(args[0], args[1], args[2], args[3], args[4])
    break
  default:
    throw new TypeError(`unknown wallet complete payload command: ${command}`)
}
