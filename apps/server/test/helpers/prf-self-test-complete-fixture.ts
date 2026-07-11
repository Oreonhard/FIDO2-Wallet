import {
  type CredentialId,
  DekIdSchema,
  UserIdSchema,
  type WalletId,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createWalletBlobAad,
  encodeBytesToBase64Url,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import {
  PrfSelfTestOptionsResponseSchema,
  RegistrationVerifyResponseSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import {
  createTodo7TestApp,
  initWallet,
  issueBearer,
  ORIGIN,
  RP_ID,
  type TestApp,
  validRegistrationPayload,
} from "./wallet-init-registration-fixture.ts"
import { createTestAuthenticator, type TestAuthenticator } from "./webauthn-fixture.ts"

const DEK_ID = DekIdSchema.parse("dek_todo8")
const USER_ID = UserIdSchema.parse("user_alice")
const WALLET_BLOB = "q2xpZW50LWVuY3J5cHRlZC13YWxsZXQtYmxvYg"
const WALLET_BLOB_NONCE = "AAAAAAAAAAAAAAAA"
const WRAPPED_DEK = "d3JhcHBlZC1kZWstY2lwaGVydGV4dC13aXRoLXRhZw"
const WRAPPED_DEK_NONCE = "AQEBAQEBAQEBAQEB"

export type RegisteredWalletFixture = {
  readonly app: TestApp
  readonly token: string
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly authenticator: TestAuthenticator
}

export async function registeredWalletFixture(): Promise<RegisteredWalletFixture> {
  const { app } = createTodo7TestApp()
  const token = await issueBearer(app, "user_alice")
  const initialized = await initWallet(app, token, "iPhone 16 Pro")
  const authenticator = createTestAuthenticator(RP_ID)
  const registration = await app.inject({
    method: "POST",
    url: "/v1/webauthn/registration/verify",
    headers: { authorization: `Bearer ${token}` },
    payload: {
      ...validRegistrationPayload({
        walletId: initialized.walletId,
        challenge: initialized.registrationOptions.challenge,
        deviceName: "iPhone 16 Pro",
      }),
      registrationResponse: authenticator.registrationResponse({
        challenge: initialized.registrationOptions.challenge,
        origin: ORIGIN,
        clientExtensionResults: { prf: { enabled: true } },
      }),
    },
  })
  const body = RegistrationVerifyResponseSchema.parse(registration.json())
  return {
    app,
    token,
    walletId: initialized.walletId,
    credentialId: body.credentialId,
    authenticator,
  }
}

export async function selfTestOptions(fixture: RegisteredWalletFixture) {
  const response = await fixture.app.inject({
    method: "POST",
    url: `/v1/wallets/${fixture.walletId}/prf-self-test/options`,
    headers: { authorization: `Bearer ${fixture.token}` },
    payload: {},
  })
  return PrfSelfTestOptionsResponseSchema.parse(response.json())
}

export async function verifySelfTest(fixture: RegisteredWalletFixture): Promise<void> {
  await verifySelfTestWithOptions(fixture, await selfTestOptions(fixture))
}

export async function verifySelfTestWithOptions(
  fixture: RegisteredWalletFixture,
  options: Awaited<ReturnType<typeof selfTestOptions>>,
): Promise<void> {
  const response = await fixture.app.inject({
    method: "POST",
    url: `/v1/wallets/${fixture.walletId}/prf-self-test/verify`,
    headers: { authorization: `Bearer ${fixture.token}` },
    payload: {
      credentialId: fixture.credentialId,
      assertionResponse: fixture.authenticator.assertionResponse({
        challenge: options.challenge,
        origin: ORIGIN,
        signCount: 1,
      }),
    },
  })
  if (response.statusCode !== 200) {
    throw new Error(`Self-test verification failed with HTTP ${response.statusCode}`)
  }
}

export function prfInputFor(
  options: Awaited<ReturnType<typeof selfTestOptions>>,
  credentialId: CredentialId,
): string {
  const input = options.prfInputsByCredential[credentialId]
  if (input === undefined) throw new Error(`Missing PRF input for credential ${credentialId}`)
  return input.first
}

export function completePayload(input: {
  readonly walletId: WalletId
  readonly credentialId: CredentialId
  readonly prfInput: string
}) {
  const walletVersion = 1
  const blobVersion = 1
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const prfInputHash = encodeBytesToBase64Url(sha256(Buffer.from(input.prfInput, "base64url")))
  const kdfInfo = `wallet-kek:v1${RP_ID}user_alice${input.walletId}${input.credentialId}${wrappingVersion}`
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8")))
  const encryptedBlobAad = encodeBytesToBase64Url(
    createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: RP_ID,
      user_id: USER_ID,
      wallet_id: input.walletId,
      wallet_version: walletVersion,
      blob_version: blobVersion,
      dek_id: DEK_ID,
      aead_alg: "AES-GCM-256",
    }).hash,
  )
  const wrappedDEKAad = encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: RP_ID,
      user_id: USER_ID,
      wallet_id: input.walletId,
      credential_id: input.credentialId,
      prf_input_hash: prfInputHash,
      wrapping_version: wrappingVersion,
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_info_hash: kdfInfoHash,
      dek_id: DEK_ID,
    }).hash,
  )
  return {
    walletVersion,
    blobVersion,
    dekId: DEK_ID,
    aeadAlg: "AES-GCM-256",
    encryptedWalletBlob: WALLET_BLOB,
    encryptedBlobNonce: WALLET_BLOB_NONCE,
    encryptedBlobAad,
    keyWrapping: {
      credentialId: input.credentialId,
      prfInput: input.prfInput,
      kdfAlg: "HKDF-SHA256",
      kdfInfo,
      wrappingAlg: "AES-GCM-256",
      wrappingVersion,
      wrappedDEK: WRAPPED_DEK,
      wrappedDEKNonce: WRAPPED_DEK_NONCE,
      wrappedDEKAad,
    },
  }
}
