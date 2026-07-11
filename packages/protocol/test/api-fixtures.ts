export const BASE64URL_ONE_BYTE = "AA"
export const BASE64URL_12_BYTES = "AAAAAAAAAAAAAAAA"
export const BASE64URL_32_BYTES = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

export const registrationResponseFixture = {
  id: BASE64URL_ONE_BYTE,
  rawId: BASE64URL_ONE_BYTE,
  type: "public-key",
  response: {
    clientDataJSON: BASE64URL_ONE_BYTE,
    attestationObject: BASE64URL_ONE_BYTE,
  },
  authenticatorAttachment: "platform",
} as const

export const assertionResponseFixture = {
  id: BASE64URL_ONE_BYTE,
  rawId: BASE64URL_ONE_BYTE,
  type: "public-key",
  response: {
    clientDataJSON: BASE64URL_ONE_BYTE,
    authenticatorData: BASE64URL_ONE_BYTE,
    signature: BASE64URL_ONE_BYTE,
    userHandle: BASE64URL_ONE_BYTE,
  },
} as const

export const keyWrappingFixture = {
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

export const CLIENT_ONLY_API_FIXTURES = {
  walletInitRequest: {
    purpose: "wallet_create",
    deviceName: "iPhone 16 Pro",
  },
  walletInitResponse: {
    walletId: "wallet_123",
    walletVersion: 1,
    serverRandom: BASE64URL_32_BYTES,
    registrationOptions: {
      challenge: BASE64URL_ONE_BYTE,
      rp: { id: "example.com", name: "Example Wallet" },
      user: {
        id: BASE64URL_ONE_BYTE,
        name: "user@example.com",
        displayName: "User",
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -8 },
      ],
      timeout: 60000,
      attestation: "none",
      excludeCredentials: [],
      authenticatorSelection: {
        residentKey: "required",
        requireResidentKey: true,
        userVerification: "required",
      },
      extensions: { prf: {} },
    },
  },
  registrationVerifyRequest: {
    walletId: "wallet_123",
    deviceName: "iPhone 16 Pro",
    registrationResponse: registrationResponseFixture,
    clientObservedPrfEnabled: true,
  },
  registrationVerifyResponse: {
    credentialId: "cred_123",
    registered: true,
    prfCapabilityStatus: "client_observed_enabled_unverified_by_server",
  },
  prfSelfTestOptionsResponse: {
    challenge: BASE64URL_ONE_BYTE,
    allowCredentials: [{ type: "public-key", id: "cred_123" }],
    userVerification: "required",
    prfInputsByCredential: {
      cred_123: { first: BASE64URL_32_BYTES },
    },
  },
  prfSelfTestVerifyRequest: {
    credentialId: "cred_123",
    assertionResponse: assertionResponseFixture,
  },
  prfSelfTestVerifyResponse: {
    verified: true,
    credentialId: "cred_123",
  },
  walletCompleteRequest: {
    walletVersion: 1,
    blobVersion: 1,
    dekId: "dek_123",
    aeadAlg: "AES-GCM-256",
    encryptedWalletBlob: BASE64URL_ONE_BYTE,
    encryptedBlobNonce: BASE64URL_12_BYTES,
    encryptedBlobAad: BASE64URL_32_BYTES,
    keyWrapping: keyWrappingFixture,
  },
  walletCompleteResponse: {
    walletId: "wallet_123",
    created: true,
    walletVersion: 1,
  },
  unlockOptionsResponse: {
    challenge: BASE64URL_ONE_BYTE,
    allowCredentials: [{ type: "public-key", id: "cred_123" }],
    userVerification: "required",
    prfInputsByCredential: {
      cred_123: { first: BASE64URL_32_BYTES },
    },
  },
  unlockVerifyRequest: {
    credentialId: "cred_123",
    assertionResponse: assertionResponseFixture,
  },
  unlockVerifyResponse: {
    verified: true,
    walletId: "wallet_123",
    walletVersion: 12,
    blobVersion: 4,
    dekId: "dek_123",
    aeadAlg: "AES-GCM-256",
    encryptedWalletBlob: BASE64URL_ONE_BYTE,
    encryptedBlobNonce: BASE64URL_12_BYTES,
    encryptedBlobAad: BASE64URL_32_BYTES,
    keyWrapping: keyWrappingFixture,
  },
} as const
