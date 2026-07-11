import {
  ASSERTION_WITH_EXTENSIONS,
  BASE64URL_12_BYTES,
  BASE64URL_32_BYTES,
  BASE64URL_ONE_BYTE,
  CREDENTIAL_FIXTURE,
  ISO_EXPIRES_AT,
  KEY_WRAPPING_FIXTURE,
  OPTIONS_FIXTURE,
  PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE,
  PAIRING_TRANSFER_TRANSCRIPT_FIXTURE,
  RECENT_ASSERTION_FIXTURE,
  RECOVERY_WRAPPING_FIXTURE,
  REGISTRATION_WITH_EXTENSIONS,
  WALLET_CIPHERTEXT_FIXTURE,
} from "./contract-fixture-values.ts"

export {
  ASSERTION_WITH_EXTENSIONS,
  BASE64URL_12_BYTES,
  BASE64URL_32_BYTES,
  BASE64URL_ONE_BYTE,
  ISO_EXPIRES_AT,
  PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE,
  PAIRING_TRANSFER_TRANSCRIPT_FIXTURE,
  REGISTRATION_WITH_EXTENSIONS,
} from "./contract-fixture-values.ts"

export const CONTRACT_FIXTURES = {
  walletInit: {
    request: { purpose: "wallet_create", deviceName: "iPhone 16 Pro" },
    response: {
      walletId: "wallet_123",
      walletVersion: 1,
      serverRandom: BASE64URL_32_BYTES,
      registrationOptions: {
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
      },
    },
  },
  registrationVerify: {
    request: {
      walletId: "wallet_123",
      deviceName: "iPhone 16 Pro",
      registrationResponse: REGISTRATION_WITH_EXTENSIONS,
      clientObservedPrfEnabled: true,
    },
    response: {
      credentialId: "cred_123",
      registered: true,
      prfCapabilityStatus: "client_observed_enabled_unverified_by_server",
    },
  },
  prfSelfTestOptions: { request: {}, response: OPTIONS_FIXTURE },
  prfSelfTestVerify: {
    request: { credentialId: "cred_123", assertionResponse: ASSERTION_WITH_EXTENSIONS },
    response: { verified: true, credentialId: "cred_123" },
  },
  walletComplete: {
    request: {
      ...WALLET_CIPHERTEXT_FIXTURE,
      walletVersion: 1,
      blobVersion: 1,
      keyWrapping: KEY_WRAPPING_FIXTURE,
    },
    response: { walletId: "wallet_123", created: true, walletVersion: 1 },
  },
  unlockOptions: { request: {}, response: OPTIONS_FIXTURE },
  unlockVerify: {
    request: { credentialId: "cred_123", assertionResponse: ASSERTION_WITH_EXTENSIONS },
    response: {
      verified: true,
      walletId: "wallet_123",
      ...WALLET_CIPHERTEXT_FIXTURE,
      keyWrapping: KEY_WRAPPING_FIXTURE,
    },
  },
  devSessions: {
    request: { userId: "user_123", deviceName: "iPhone 16 Pro" },
    response: {
      accessToken: "dev_session_token_123",
      tokenType: "Bearer",
      userId: "user_123",
      expiresAt: ISO_EXPIRES_AT,
    },
  },
  recoveryWrappings: {
    request: RECOVERY_WRAPPING_FIXTURE,
    response: { stored: true, walletId: "wallet_123", wrappingVersion: 2 },
  },
  recoveryOptions: {
    request: {},
    response: {
      walletId: "wallet_123",
      ...WALLET_CIPHERTEXT_FIXTURE,
      recoveryWrappings: [RECOVERY_WRAPPING_FIXTURE],
    },
  },
  recoveryComplete: {
    request: {
      expectedWalletVersion: 12,
      deviceName: "Replacement device",
      registrationResponse: REGISTRATION_WITH_EXTENSIONS,
      clientObservedPrfEnabled: true,
      keyWrapping: KEY_WRAPPING_FIXTURE,
    },
    response: {
      recovered: true,
      walletId: "wallet_123",
      credentialId: "cred_123",
      walletVersion: 13,
    },
  },
  pairingSessions: {
    request: {
      d1DeviceName: "Primary device",
      d1EphemeralPublicKey: BASE64URL_32_BYTES,
      recentAssertion: RECENT_ASSERTION_FIXTURE,
    },
    response: {
      sessionId: "pair_123",
      walletId: "wallet_123",
      walletVersion: 12,
      d1EphemeralPublicKey: BASE64URL_32_BYTES,
      pairingQrPayloadHash: BASE64URL_32_BYTES,
      state: "created",
      expiresAt: ISO_EXPIRES_AT,
    },
  },
  pairingJoin: {
    request: {
      sessionId: "pair_123",
      d2DeviceName: "Second device",
      d2EphemeralPublicKey: BASE64URL_32_BYTES,
    },
    response: {
      preRegistrationTranscript: PAIRING_PRE_REGISTRATION_TRANSCRIPT_FIXTURE,
      preRegistrationTranscriptHash: BASE64URL_32_BYTES,
      state: "joined",
      expiresAt: ISO_EXPIRES_AT,
    },
  },
  pairingApprove: {
    request: {
      sessionId: "pair_123",
      preRegistrationTranscriptHash: BASE64URL_32_BYTES,
      sasConfirmed: true,
    },
    response: { approved: true, sessionId: "pair_123", state: "approved" },
  },
  pairingDekTransfer: {
    request: {
      sessionId: "pair_123",
      transferTranscript: PAIRING_TRANSFER_TRANSCRIPT_FIXTURE,
      transferTranscriptHash: BASE64URL_32_BYTES,
      encryptedDekPayload: BASE64URL_ONE_BYTE,
      encryptedDekPayloadNonce: BASE64URL_12_BYTES,
      encryptedDekPayloadAad: BASE64URL_32_BYTES,
      encryptedDekPayloadHash: BASE64URL_32_BYTES,
    },
    response: { accepted: true, sessionId: "pair_123", state: "dek_transferred" },
  },
  pairingComplete: {
    request: {
      sessionId: "pair_123",
      transferTranscriptHash: BASE64URL_32_BYTES,
      keyWrapping: KEY_WRAPPING_FIXTURE,
    },
    response: {
      completed: true,
      sessionId: "pair_123",
      credentialId: "cred_123",
      wrappingVersion: 1,
    },
  },
  credentialRevoke: {
    request: { reason: "device_lost", expectedWalletVersion: 12 },
    response: { revoked: true, credentialId: "cred_123", rotationRecommended: true },
  },
  rotationOptions: {
    request: {},
    response: {
      walletId: "wallet_123",
      currentWalletVersion: 12,
      currentDekId: "dek_123",
      activeCredentials: [CREDENTIAL_FIXTURE],
      recoveryWrappings: [RECOVERY_WRAPPING_FIXTURE],
    },
  },
  rotationComplete: {
    request: {
      expectedWalletVersion: 12,
      ...WALLET_CIPHERTEXT_FIXTURE,
      activeKeyWrappings: [KEY_WRAPPING_FIXTURE],
      activeRecoveryWrappings: [RECOVERY_WRAPPING_FIXTURE],
    },
    response: { rotated: true, walletId: "wallet_123", walletVersion: 12, dekId: "dek_123" },
  },
  transactionReauthEvents: {
    request: {
      challengeId: "challenge_123",
      credentialId: "cred_123",
      proofHash: BASE64URL_32_BYTES,
      assertionResponse: ASSERTION_WITH_EXTENSIONS,
      reauthenticatedAt: ISO_EXPIRES_AT,
    },
    response: { recorded: true, challengeId: "challenge_123" },
  },
} as const
