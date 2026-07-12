import { describe, expect, it } from "vitest"
import { WrappingVersionSchema } from "../src/ids.ts"
import {
  assertExpectedWalletVersion,
  assertWalletVersionNotRolledBack,
  WalletRollbackError,
  WalletRollbackVectorSchema,
} from "../src/rollback-vectors.ts"

describe("rollback-vectors", () => {
  it("Given a version vector When parsed Then wallet wrapping and DEK versions are typed positive integers", () => {
    const vector = {
      walletVersion: 3,
      wrappingVersion: WrappingVersionSchema.parse(2),
      dekVersion: 2,
      expectedWalletVersion: 3,
    }

    const parsed = WalletRollbackVectorSchema.parse(vector)

    expect(parsed).toEqual(vector)
  })

  it("Given a lower server wallet version When checked before decrypt Then rollback is rejected", () => {
    const lastSeenWalletVersion = 5
    const observedWalletVersion = 4

    expect(() =>
      assertWalletVersionNotRolledBack({ lastSeenWalletVersion, observedWalletVersion }),
    ).toThrowError(expect.objectContaining({ code: "stale_wallet_version" }))
  })

  it("Given a stale expected wallet version When checked for CAS Then optimistic conflict is explicit", () => {
    const expectedWalletVersion = 7
    const currentWalletVersion = 8

    expect(() =>
      assertExpectedWalletVersion({ expectedWalletVersion, currentWalletVersion }),
    ).toThrowError(expect.objectContaining({ code: "wallet_version_conflict" }))
  })

  it("Given rollback errors When caught Then callers can branch by stable code", () => {
    const error = new WalletRollbackError("wallet_version_conflict")

    expect(error.name).toBe("WalletRollbackError")
    expect(error.code).toBe("wallet_version_conflict")
  })
})
