export const BASE64URL_ONE_BYTE = "AA"
export const BASE64URL_12_BYTES = "AAAAAAAAAAAAAAAA"
export const BASE64URL_32_BYTES = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
export const ISO_EXPIRES_AT = "2026-07-10T12:00:00.000Z"

export const REGISTRATION_WITH_EXTENSIONS = {
  id: BASE64URL_ONE_BYTE,
  rawId: BASE64URL_ONE_BYTE,
  type: "public-key",
  response: {
    clientDataJSON: BASE64URL_ONE_BYTE,
    attestationObject: BASE64URL_ONE_BYTE,
    authenticatorData: BASE64URL_ONE_BYTE,
    transports: ["internal"],
    publicKey: BASE64URL_ONE_BYTE,
    publicKeyAlgorithm: -7,
  },
  authenticatorAttachment: "platform",
  clientExtensionResults: { credProps: { rk: true }, prf: { enabled: true } },
} as const

export const ASSERTION_WITH_EXTENSIONS = {
  id: BASE64URL_ONE_BYTE,
  rawId: BASE64URL_ONE_BYTE,
  type: "public-key",
  response: {
    clientDataJSON: BASE64URL_ONE_BYTE,
    authenticatorData: BASE64URL_ONE_BYTE,
    signature: BASE64URL_ONE_BYTE,
    userHandle: BASE64URL_ONE_BYTE,
  },
  authenticatorAttachment: "platform",
  clientExtensionResults: { appid: false, prf: { enabled: true } },
} as const

export const CREDENTIAL_FIXTURE = { type: "public-key", id: "cred_123" } as const

export const OPTIONS_FIXTURE = {
  challenge: BASE64URL_ONE_BYTE,
  allowCredentials: [CREDENTIAL_FIXTURE],
  userVerification: "required",
  prfInputsByCredential: { cred_123: { first: BASE64URL_32_BYTES } },
} as const

export const WALLET_REGISTRATION_OPTIONS_FIXTURE = {
  challenge: BASE64URL_ONE_BYTE,
  rp: { id: "example.com", name: "Example Wallet" },
  user: { id: BASE64URL_ONE_BYTE, name: "user@example.com", displayName: "User" },
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  timeout: 60000,
  attestation: "none",
  excludeCredentials: [],
  authenticatorSelection: {
    residentKey: "required",
    requireResidentKey: true,
    userVerification: "required",
  },
  extensions: { prf: {} },
} as const

export const PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE = {
  protocol: "wallet-pairing:v1",
  sessionId: "pair_123",
  walletId: "wallet_123",
  walletVersion: 12,
  d1EphemeralPublicKey: BASE64URL_32_BYTES,
  d2EphemeralPublicKey: BASE64URL_32_BYTES,
  d1DeviceName: "Primary device",
  d2DeviceName: "Second device",
} as const

export const PAIRING_TRANSFER_TRANSCRIPT_FIXTURE = {
  ...PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE,
  newCredentialId: "cred_new",
} as const

export const KEY_WRAPPING_FIXTURE = {
  credentialId: "cred_123",
  prfInput: BASE64URL_32_BYTES,
  kdfAlg: "HKDF-SHA256",
  kdfInfo: "wallet-kek:v1:example.com:user_123:wallet_123:cred_123:1",
  wrappingAlg: "AES-GCM-256",
  wrappingVersion: 1,
  wrappedDEK: BASE64URL_ONE_BYTE,
  wrappedDEKNonce: BASE64URL_12_BYTES,
  wrappedDEKAad: BASE64URL_32_BYTES,
} as const

export const RECOVERY_WRAPPING_FIXTURE = {
  recoveryKeyId: "recovery_123",
  recoveryMethodType: "random_code",
  walletVersion: 12,
  dekId: "dek_123",
  kdfAlg: "HKDF-SHA256",
  kdfSalt: BASE64URL_32_BYTES,
  kdfInfo: "wallet-recovery:v1:example.com:user_123:wallet_123:12",
  wrappingAlg: "AES-GCM-256",
  wrappingVersion: 2,
  wrappedDEK: BASE64URL_ONE_BYTE,
  wrappedDEKNonce: BASE64URL_12_BYTES,
  wrappedDEKAad: BASE64URL_32_BYTES,
} as const

export const WALLET_CIPHERTEXT_FIXTURE = {
  walletVersion: 12,
  blobVersion: 4,
  dekId: "dek_123",
  aeadAlg: "AES-GCM-256",
  encryptedWalletBlob: BASE64URL_ONE_BYTE,
  encryptedBlobNonce: BASE64URL_12_BYTES,
  encryptedBlobAad: BASE64URL_32_BYTES,
} as const

export const RECENT_ASSERTION_FIXTURE = {
  challengeId: "challenge_123",
  credentialId: "cred_123",
  assertionResponse: ASSERTION_WITH_EXTENSIONS,
} as const
