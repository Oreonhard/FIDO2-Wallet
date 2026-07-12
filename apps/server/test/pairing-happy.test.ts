import { describe, expect, it } from "vitest"
import { canonicalTranscriptHash, pairingTransferAad } from "../src/pairing/client-crypto.ts"
import type { PairingJoinResponse } from "../src/pairing/schema-types.ts"
import {
  CIPHERTEXT,
  HASH,
  keyWrapping,
  NEW_CREDENTIAL,
  NONCE,
  PUBLIC_KEY_D1,
  PUBLIC_KEY_D2,
  pairingFixture,
  WALLET,
} from "./helpers/pairing-happy-fixture.ts"

describe("pairing happy path", () => {
  it("Given an authenticated wallet owner When create join approve relay and complete run Then only opaque ciphertext is relayed and D2 wrapping is stored", async () => {
    // Given
    const fixture = await pairingFixture()

    // When
    const created = await fixture.inject({
      method: "POST",
      url: `/v1/wallets/${WALLET}/pairing/sessions`,
      payload: {
        d1DeviceName: "iPhone 16 Pro",
        d1EphemeralPublicKey: PUBLIC_KEY_D1,
        recentAssertion: fixture.recentAssertion(),
      },
    })
    const sessionId = created.json<{ readonly sessionId: string }>().sessionId
    const joined = await fixture.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/join`,
      payload: {
        sessionId,
        d2DeviceName: "iPad Pro",
        d2EphemeralPublicKey: PUBLIC_KEY_D2,
      },
    })
    const joinBody = joined.json<PairingJoinResponse>()
    const approved = await fixture.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/approve`,
      payload: {
        sessionId,
        preRegistrationTranscriptHash: joinBody.preRegistrationTranscriptHash,
        sasConfirmed: true,
      },
    })
    const transferTranscript = {
      ...joinBody.preRegistrationTranscript,
      newCredentialId: NEW_CREDENTIAL,
    }
    const transferTranscriptHash = canonicalTranscriptHash(transferTranscript)
    const transferred = await fixture.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/dek-transfer`,
      payload: {
        sessionId,
        transferTranscript,
        transferTranscriptHash,
        encryptedDekPayload: CIPHERTEXT,
        encryptedDekPayloadNonce: NONCE,
        encryptedDekPayloadAad: pairingTransferAad(transferTranscript),
        encryptedDekPayloadHash: HASH,
      },
    })
    const completed = await fixture.inject({
      method: "POST",
      url: `/v1/pairing/${sessionId}/complete`,
      payload: {
        sessionId,
        transferTranscriptHash,
        keyWrapping: keyWrapping(),
      },
    })

    // Then
    expect(created.statusCode).toBe(201)
    expect(joined.statusCode).toBe(200)
    expect(approved.statusCode).toBe(200)
    expect(transferred.statusCode).toBe(200)
    expect(completed.statusCode).toBe(200)
    expect(completed.json()).toMatchObject({
      completed: true,
      sessionId,
      credentialId: NEW_CREDENTIAL,
      wrappingVersion: 1,
    })
    expect(JSON.stringify(fixture.service.snapshot())).not.toMatch(
      /walletDEK|rawDEK|sharedSecret|plaintext|secret/iu,
    )
    expect(fixture.service.snapshot().keyWrappings).toEqual([
      expect.objectContaining({
        credentialId: NEW_CREDENTIAL,
        wrappedDek: keyWrapping().wrappedDEK,
      }),
    ])
  })

  it("Given a fake recent assertion When creating a pairing session Then the server rejects it before persisting a session", async () => {
    // Given
    const fixture = await pairingFixture()
    const assertion = fixture.recentAssertion()

    // When
    const created = await fixture.inject({
      method: "POST",
      url: `/v1/wallets/${WALLET}/pairing/sessions`,
      payload: {
        d1DeviceName: "iPhone 16 Pro",
        d1EphemeralPublicKey: PUBLIC_KEY_D1,
        recentAssertion: {
          ...assertion,
          assertionResponse: {
            id: "assertion-id",
            rawId: "assertion-id",
            type: "public-key",
            response: {
              clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
              authenticatorData: "AQID",
              signature: "BAUG",
            },
            clientExtensionResults: {},
          },
        },
      },
    })

    // Then
    expect(created.statusCode).toBe(400)
    expect(created.json()).toMatchObject({
      error: { code: "assertion_invalid" },
    })
    expect(fixture.service.snapshot().sessions).toEqual([])
  })
})
