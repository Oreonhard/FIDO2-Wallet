import { describe, expect, it } from "vitest"
import {
  RecoveryCompleteResponseSchema,
  RecoveryOptionsResponseSchema,
  RecoveryWrappingsResponseSchema,
} from "../../../../packages/protocol/src/future-schemas.ts"
import { createRecoveryTestHarness, recoveryWrappingPayload } from "../helpers/recovery-fixture.ts"

const SENTINEL = "RECOVERY_PLAINTEXT_SENTINEL_DO_NOT_STORE"
const SECRET_PATTERN =
  /recoverySecret|walletPlaintext|walletDEK|prfOutput|RECOVERY_PLAINTEXT_SENTINEL_DO_NOT_STORE/u

describe("recovery e2e", () => {
  it("Given client ciphertext recovery wrapping When storing and reading options Then only ciphertext metadata is returned", async () => {
    const harness = await createRecoveryTestHarness()
    try {
      const wrapping = recoveryWrappingPayload(harness.walletId)

      const stored = await harness.storeRecoveryWrapping(wrapping)
      const options = RecoveryOptionsResponseSchema.parse((await harness.optionsResponse()).json())

      const storedBody = RecoveryWrappingsResponseSchema.parse(stored.json())
      expect(stored.statusCode).toBe(200)
      expect(storedBody.stored).toBe(true)
      expect(options.recoveryWrappings[0]).toMatchObject(wrapping)
      expect(JSON.stringify(options)).not.toMatch(SECRET_PATTERN)
      expect(harness.persistedRecoveryJson()).not.toMatch(SECRET_PATTERN)
    } finally {
      await harness.app.close()
    }
  })

  it("Given a stale recovery wrapping When storing it Then the wallet version guard rejects it", async () => {
    const harness = await createRecoveryTestHarness()
    try {
      const response = await harness.storeRecoveryWrapping({
        ...recoveryWrappingPayload(harness.walletId),
        walletVersion: 2,
      })

      expect(response.statusCode).toBe(409)
      expect(response.json()).toMatchObject({ error: { code: "recovery_conflict" } })
    } finally {
      await harness.app.close()
    }
  })

  it("Given a plaintext recovery secret request When sent to recovery routes Then it is rejected before persistence", async () => {
    const harness = await createRecoveryTestHarness()
    try {
      const response = await harness.storeRecoveryWrapping({
        ...recoveryWrappingPayload(harness.walletId),
        recoverySecret: SENTINEL,
      })

      expect(response.statusCode).toBe(400)
      expect(response.json()).toMatchObject({ error: { code: "forbidden_server_secret" } })
      expect(harness.persistedRecoveryJson()).not.toContain(SENTINEL)
    } finally {
      await harness.app.close()
    }
  })

  it("Given local recovery succeeded with a new passkey When recovery completes Then the new key wrapping can unlock", async () => {
    const harness = await createRecoveryTestHarness()
    try {
      await harness.storeRecoveryWrapping(recoveryWrappingPayload(harness.walletId))
      const options = RecoveryOptionsResponseSchema.parse((await harness.optionsResponse()).json())
      const newPasskey = harness.newPasskey()

      const complete = await harness.completeRecovery({
        registrationChallenge: options.registrationOptions.challenge,
        newPasskey,
      })
      const recovered = RecoveryCompleteResponseSchema.parse(complete.json())
      const unlock = await harness.unlockWithNewPasskey(newPasskey, recovered.credentialId)

      expect(complete.statusCode).toBe(200)
      expect(recovered.recovered).toBe(true)
      expect(recovered.credentialId).not.toBe(harness.credentialId)
      expect(unlock.statusCode).toBe(200)
      expect(JSON.stringify(complete.json())).not.toMatch(SECRET_PATTERN)
    } finally {
      await harness.app.close()
    }
  })

  it("Given wrong recovery key local AEAD failure When no local unwrap occurs Then server completion is not called", async () => {
    const harness = await createRecoveryTestHarness()
    try {
      await harness.storeRecoveryWrapping(recoveryWrappingPayload(harness.walletId))

      await expect(harness.localRecoveryUnwrapWithWrongKey()).rejects.toThrow(
        "authentication_failed",
      )
      expect(harness.completeCalls()).toBe(0)
    } finally {
      await harness.app.close()
    }
  })
})
