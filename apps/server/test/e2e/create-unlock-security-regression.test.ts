import { Buffer } from "node:buffer"
import { describe, expect, it } from "vitest"
import { type DekId, UserIdSchema, type WalletId } from "../../../../packages/protocol/src/ids.ts"
import {
  createWalletBlobAad,
  decodeBase64UrlToBytes,
  decryptWalletBlob,
  encodeBytesToBase64Url,
  encryptWalletBlob,
} from "../../../../packages/protocol/src/index.ts"
import {
  RegistrationVerifyResponseSchema,
  UnlockOptionsResponseSchema,
  UnlockVerifyResponseSchema,
  WalletCompleteResponseSchema,
} from "../../../../packages/protocol/src/schemas.ts"
import {
  completePayload,
  prfInputFor,
  selfTestOptions,
  verifySelfTestWithOptions,
} from "../helpers/prf-self-test-complete-fixture.ts"
import {
  createTodo7TestApp,
  initWallet,
  issueBearer,
  ORIGIN,
  RP_ID,
  type TestApp,
} from "../helpers/wallet-init-registration-fixture.ts"
import { createDeterministicAuthenticator } from "./fixtures/create-unlock/deterministic-webauthn.ts"

const USER_ID = UserIdSchema.parse("user_alice")
const WALLET_DEK = Uint8Array.from({ length: 32 }, (_, index) => index + 1)
const WALLET_BLOB_NONCE = Uint8Array.from({ length: 12 }, (_, index) => index + 32)
const WALLET_PLAINTEXT = Uint8Array.from(Buffer.from("native-wallet-plaintext", "utf8"))

describe("create-unlock security regressions", () => {
  it("Given native-encrypted wallet material When unlock verify returns it Then AAD matches the returned wallet version", async () => {
    const { app } = createTodo7TestApp()
    try {
      const wallet = await selfTestedWallet(app)
      const payloadBase = completePayload({
        walletId: wallet.initialized.walletId,
        credentialId: wallet.registered.credentialId,
        prfInput: prfInputFor(wallet.selfTest, wallet.registered.credentialId),
      })
      const requestAad = walletBlobAad({
        walletId: wallet.initialized.walletId,
        walletVersion: payloadBase.walletVersion,
        blobVersion: payloadBase.blobVersion,
        dekId: payloadBase.dekId,
        aeadAlg: "AES-GCM-256",
      })
      const complete = await app.inject({
        method: "POST",
        url: `/v1/wallets/${wallet.initialized.walletId}/complete`,
        headers: { authorization: `Bearer ${wallet.token}` },
        payload: {
          ...payloadBase,
          encryptedWalletBlob: encodeBytesToBase64Url(
            encryptWalletBlob({
              key: WALLET_DEK,
              nonce: WALLET_BLOB_NONCE,
              plaintext: WALLET_PLAINTEXT,
              aad: requestAad,
            }),
          ),
          encryptedBlobNonce: encodeBytesToBase64Url(WALLET_BLOB_NONCE),
          encryptedBlobAad: encodeBytesToBase64Url(requestAad.hash),
        },
      })
      const completed = WalletCompleteResponseSchema.parse(complete.json())
      const options = await unlockOptions(app, wallet.token, wallet.initialized.walletId)

      const verify = await unlockVerify({
        app,
        token: wallet.token,
        walletId: wallet.initialized.walletId,
        credentialId: wallet.registered.credentialId,
        authenticator: wallet.authenticator,
        challenge: options.challenge,
        signCount: 2,
      })
      const verified = UnlockVerifyResponseSchema.parse(verify.json())
      const returnedAad = walletBlobAad({
        walletId: verified.walletId,
        walletVersion: verified.walletVersion,
        blobVersion: verified.blobVersion,
        dekId: verified.dekId,
        aeadAlg: verified.aeadAlg,
      })

      expect(complete.statusCode).toBe(200)
      expect(verify.statusCode).toBe(200)
      expect(verified.walletVersion).toBe(completed.walletVersion)
      expect(verified.encryptedBlobAad).toBe(encodeBytesToBase64Url(returnedAad.hash))
      expect(
        decryptWalletBlob({
          key: WALLET_DEK,
          nonce: decodeBase64UrlToBytes(verified.encryptedBlobNonce),
          ciphertext: decodeBase64UrlToBytes(verified.encryptedWalletBlob),
          aad: returnedAad,
        }),
      ).toEqual(WALLET_PLAINTEXT)
    } finally {
      await app.close()
    }
  })

  it("Given a successful unlock When unlock options are requested again Then a fresh challenge can unlock again", async () => {
    const { app } = createTodo7TestApp()
    try {
      const wallet = await completedWallet(app)
      const firstOptions = await unlockOptions(app, wallet.token, wallet.initialized.walletId)
      const firstVerify = await unlockVerify({
        app,
        token: wallet.token,
        walletId: wallet.initialized.walletId,
        credentialId: wallet.registered.credentialId,
        authenticator: wallet.authenticator,
        challenge: firstOptions.challenge,
        signCount: 2,
      })

      const secondOptionsResponse = await app.inject({
        method: "POST",
        url: `/v1/wallets/${wallet.initialized.walletId}/unlock/options`,
        headers: { authorization: `Bearer ${wallet.token}` },
        payload: {},
      })

      expect(firstVerify.statusCode).toBe(200)
      expect(secondOptionsResponse.statusCode).toBe(200)

      const secondOptions = UnlockOptionsResponseSchema.parse(secondOptionsResponse.json())
      const secondVerify = await unlockVerify({
        app,
        token: wallet.token,
        walletId: wallet.initialized.walletId,
        credentialId: wallet.registered.credentialId,
        authenticator: wallet.authenticator,
        challenge: secondOptions.challenge,
        signCount: 3,
      })

      expect(secondOptions.challenge).not.toBe(firstOptions.challenge)
      expect(secondVerify.statusCode).toBe(200)
    } finally {
      await app.close()
    }
  })
})

async function selfTestedWallet(app: TestApp) {
  const token = await issueBearer(app, "user_alice")
  const initialized = await initWallet(app, token, "iPhone 16 Pro")
  const authenticator = createDeterministicAuthenticator()
  const registration = await app.inject({
    method: "POST",
    url: "/v1/webauthn/registration/verify",
    headers: { authorization: `Bearer ${token}` },
    payload: {
      walletId: initialized.walletId,
      deviceName: "iPhone 16 Pro",
      registrationResponse: authenticator.registrationResponse({
        challenge: initialized.registrationOptions.challenge,
      }),
      clientObservedPrfEnabled: true,
    },
  })
  const registered = RegistrationVerifyResponseSchema.parse(registration.json())
  const selfTest = await selfTestOptions({
    app,
    token,
    walletId: initialized.walletId,
    credentialId: registered.credentialId,
    authenticator,
  })
  await verifySelfTestWithOptions(
    {
      app,
      token,
      walletId: initialized.walletId,
      credentialId: registered.credentialId,
      authenticator,
    },
    selfTest,
  )
  return { token, initialized, registered, authenticator, selfTest }
}

async function completedWallet(app: TestApp) {
  const wallet = await selfTestedWallet(app)
  const complete = await app.inject({
    method: "POST",
    url: `/v1/wallets/${wallet.initialized.walletId}/complete`,
    headers: { authorization: `Bearer ${wallet.token}` },
    payload: completePayload({
      walletId: wallet.initialized.walletId,
      credentialId: wallet.registered.credentialId,
      prfInput: prfInputFor(wallet.selfTest, wallet.registered.credentialId),
    }),
  })
  expect(complete.statusCode).toBe(200)
  return wallet
}

async function unlockOptions(app: TestApp, token: string, walletId: string) {
  const response = await app.inject({
    method: "POST",
    url: `/v1/wallets/${walletId}/unlock/options`,
    headers: { authorization: `Bearer ${token}` },
    payload: {},
  })
  expect(response.statusCode).toBe(200)
  return UnlockOptionsResponseSchema.parse(response.json())
}

async function unlockVerify(input: {
  readonly app: TestApp
  readonly token: string
  readonly walletId: string
  readonly credentialId: string
  readonly authenticator: ReturnType<typeof createDeterministicAuthenticator>
  readonly challenge: string
  readonly signCount: number
}) {
  return input.app.inject({
    method: "POST",
    url: `/v1/wallets/${input.walletId}/unlock/verify`,
    headers: { authorization: `Bearer ${input.token}` },
    payload: {
      credentialId: input.credentialId,
      assertionResponse: input.authenticator.assertionResponse({
        challenge: input.challenge,
        origin: ORIGIN,
        signCount: input.signCount,
      }),
    },
  })
}

function walletBlobAad(input: {
  readonly walletId: WalletId
  readonly walletVersion: number
  readonly blobVersion: number
  readonly dekId: DekId
  readonly aeadAlg: "AES-GCM-256"
}) {
  return createWalletBlobAad({
    purpose: "wallet-blob",
    rp_id: RP_ID,
    user_id: USER_ID,
    wallet_id: input.walletId,
    wallet_version: input.walletVersion,
    blob_version: input.blobVersion,
    dek_id: input.dekId,
    aead_alg: input.aeadAlg,
  })
}
