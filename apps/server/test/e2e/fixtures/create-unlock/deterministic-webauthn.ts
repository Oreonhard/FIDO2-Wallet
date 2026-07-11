import { createHash, createPrivateKey, type KeyObject, sign } from "node:crypto"

type RegistrationResponseFixture = {
  readonly id: string
  readonly rawId: string
  readonly response: {
    readonly clientDataJSON: string
    readonly attestationObject: string
  }
  readonly clientExtensionResults: Readonly<Record<string, unknown>>
  readonly type: "public-key"
}

type AssertionResponseFixture = {
  readonly id: string
  readonly rawId: string
  readonly response: {
    readonly clientDataJSON: string
    readonly authenticatorData: string
    readonly signature: string
  }
  readonly clientExtensionResults: Readonly<Record<string, unknown>>
  readonly type: "public-key"
}

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"
const CREDENTIAL_ID = "ZGV0ZXJtaW5pc3RpYy1jcmVkLTE"
const PRIVATE_JWK = {
  kty: "EC",
  x: "BVZ94QvLcaLyyrWTvrf_YPQT2lrvYfi17j_wo65Ku4E",
  y: "cyW6ur0XQzaSzyI0KMYj8rk2xNVXbDWHaQf5Opf61f4",
  crv: "P-256",
  d: "Pinri73UODLdF84BpXGuqCs0wgB0C9yRTyaBzCvgnOs",
}

export type DeterministicAuthenticator = {
  readonly credentialId: string
  readonly registrationResponse: (input: {
    readonly challenge: string
  }) => RegistrationResponseFixture
  readonly assertionResponse: (input: {
    readonly challenge: string
    readonly origin: string
    readonly signCount: number
  }) => AssertionResponseFixture
}

export function createDeterministicAuthenticator(): DeterministicAuthenticator {
  const privateKey = createPrivateKey({ key: PRIVATE_JWK, format: "jwk" })
  const publicKey = createPrivateKey({ key: PRIVATE_JWK, format: "jwk" })
  return {
    credentialId: CREDENTIAL_ID,
    registrationResponse: (input) => registrationResponse(publicKey, input.challenge),
    assertionResponse: (input) => assertionResponse(privateKey, input),
  }
}

function registrationResponse(
  publicKey: KeyObject,
  challenge: string,
): RegistrationResponseFixture {
  const credentialId = Buffer.from(CREDENTIAL_ID, "base64url")
  const credentialIdLength = Buffer.alloc(2)
  credentialIdLength.writeUInt16BE(credentialId.byteLength)
  const attestedCredentialData = Buffer.concat([
    Buffer.alloc(16),
    credentialIdLength,
    credentialId,
    cosePublicKey(publicKey),
  ])
  return {
    id: CREDENTIAL_ID,
    rawId: CREDENTIAL_ID,
    response: {
      clientDataJSON: clientData("webauthn.create", challenge).toString("base64url"),
      attestationObject: attestationObject(
        authenticatorData({ flags: 0x45, signCount: 0, attestedCredentialData }),
      ).toString("base64url"),
    },
    clientExtensionResults: { prf: { enabled: true } },
    type: "public-key",
  }
}

function assertionResponse(
  privateKey: KeyObject,
  input: { readonly challenge: string; readonly signCount: number },
): AssertionResponseFixture {
  const data = clientData("webauthn.get", input.challenge)
  const authData = authenticatorData({ flags: 0x05, signCount: input.signCount })
  const signedData = Buffer.concat([authData, createHash("sha256").update(data).digest()])
  return {
    id: CREDENTIAL_ID,
    rawId: CREDENTIAL_ID,
    response: {
      clientDataJSON: data.toString("base64url"),
      authenticatorData: authData.toString("base64url"),
      signature: sign("sha256", signedData, privateKey).toString("base64url"),
    },
    clientExtensionResults: {},
    type: "public-key",
  }
}

function clientData(type: "webauthn.create" | "webauthn.get", challenge: string): Buffer {
  return Buffer.from(JSON.stringify({ type, challenge, origin: ORIGIN, crossOrigin: false }))
}

function byteString(value: Uint8Array): Buffer {
  if (value.byteLength > 255) throw new RangeError("fixture byte string is too large")
  if (value.byteLength < 24) return Buffer.concat([Buffer.from([0x40 + value.byteLength]), value])
  return Buffer.concat([Buffer.from([0x58, value.byteLength]), value])
}

function cosePublicKey(publicKey: KeyObject): Buffer {
  const jwk = publicKey.export({ format: "jwk" })
  if (jwk.kty !== "EC" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new TypeError("fixture key must be an EC JWK")
  }
  const x = Buffer.from(jwk.x, "base64url")
  const y = Buffer.from(jwk.y, "base64url")
  return Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]),
    byteString(x),
    Buffer.from([0x22]),
    byteString(y),
  ])
}

function authenticatorData(options: {
  readonly flags: number
  readonly signCount: number
  readonly attestedCredentialData?: Buffer
}): Buffer {
  const counter = Buffer.alloc(4)
  counter.writeUInt32BE(options.signCount)
  return Buffer.concat([
    createHash("sha256").update(RP_ID).digest(),
    Buffer.from([options.flags]),
    counter,
    options.attestedCredentialData ?? Buffer.alloc(0),
  ])
}

function attestationObject(authData: Buffer): Buffer {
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
