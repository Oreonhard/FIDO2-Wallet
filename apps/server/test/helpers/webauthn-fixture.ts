import { createHash, generateKeyPairSync, type KeyObject, randomBytes, sign } from "node:crypto"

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

type RegistrationResponseOptions = {
  readonly challenge: string
  readonly origin: string
  readonly userVerified?: boolean
  readonly clientExtensionResults?: Readonly<Record<string, unknown>>
}

type AssertionResponseOptions = RegistrationResponseOptions & {
  readonly signCount: number
}

export type TestAuthenticator = {
  readonly credentialId: string
  readonly registrationResponse: (
    options: RegistrationResponseOptions,
  ) => RegistrationResponseFixture
  readonly assertionResponse: (options: AssertionResponseOptions) => AssertionResponseFixture
}

function clientData(type: "webauthn.create" | "webauthn.get", challenge: string, origin: string) {
  return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }))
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
  readonly rpId: string
  readonly flags: number
  readonly signCount: number
  readonly attestedCredentialData?: Buffer
}): Buffer {
  const counter = Buffer.alloc(4)
  counter.writeUInt32BE(options.signCount)
  return Buffer.concat([
    createHash("sha256").update(options.rpId).digest(),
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

export function createTestAuthenticator(rpId: string): TestAuthenticator {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  const credentialId = randomBytes(16)
  const credentialIdLength = Buffer.alloc(2)
  credentialIdLength.writeUInt16BE(credentialId.byteLength)
  const attestedCredentialData = Buffer.concat([
    Buffer.alloc(16),
    credentialIdLength,
    credentialId,
    cosePublicKey(publicKey),
  ])

  return {
    credentialId: credentialId.toString("base64url"),
    registrationResponse(options) {
      const data = clientData("webauthn.create", options.challenge, options.origin)
      const flags = options.userVerified === false ? 0x41 : 0x45
      const authData = authenticatorData({ rpId, flags, signCount: 0, attestedCredentialData })
      return {
        id: credentialId.toString("base64url"),
        rawId: credentialId.toString("base64url"),
        response: {
          clientDataJSON: data.toString("base64url"),
          attestationObject: attestationObject(authData).toString("base64url"),
        },
        clientExtensionResults: options.clientExtensionResults ?? {},
        type: "public-key",
      }
    },
    assertionResponse(options) {
      const data = clientData("webauthn.get", options.challenge, options.origin)
      const flags = options.userVerified === false ? 0x01 : 0x05
      const authData = authenticatorData({ rpId, flags, signCount: options.signCount })
      const signedData = Buffer.concat([authData, createHash("sha256").update(data).digest()])
      return {
        id: credentialId.toString("base64url"),
        rawId: credentialId.toString("base64url"),
        response: {
          clientDataJSON: data.toString("base64url"),
          authenticatorData: authData.toString("base64url"),
          signature: sign("sha256", signedData, privateKey).toString("base64url"),
        },
        clientExtensionResults: options.clientExtensionResults ?? {},
        type: "public-key",
      }
    },
  }
}
