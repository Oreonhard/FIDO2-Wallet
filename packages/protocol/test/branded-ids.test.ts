import { describe, expect, it } from "vitest"
import {
  ChallengeIdSchema,
  CredentialIdSchema,
  DekIdSchema,
  PairingIdSchema,
  type UserId,
  UserIdSchema,
  type WalletId,
  WalletIdSchema,
  WrappingVersionSchema,
} from "../src/index.ts"

type IsAssignable<Source, Target> = Source extends Target ? true : false
const userIsNotWallet: IsAssignable<UserId, WalletId> = false
const walletIsNotUser: IsAssignable<WalletId, UserId> = false

describe("branded ID mixup", () => {
  it("Given branded IDs When parsed at runtime Then only their own prefix is accepted", () => {
    expect(UserIdSchema.parse("user_123")).toBe("user_123")
    expect(WalletIdSchema.parse("wallet_123")).toBe("wallet_123")
    expect(CredentialIdSchema.parse("cred_123")).toBe("cred_123")
    expect(DekIdSchema.parse("dek_123")).toBe("dek_123")
    expect(PairingIdSchema.parse("pair_123")).toBe("pair_123")
    expect(ChallengeIdSchema.parse("challenge_123")).toBe("challenge_123")
    expect(WrappingVersionSchema.parse(1)).toBe(1)
    expect(() => WalletIdSchema.parse("user_123")).toThrow()
    expect(() => PairingIdSchema.parse("pairing_123")).toThrow()
    expect(() => WrappingVersionSchema.parse(0)).toThrow()
  })

  it("Given branded IDs When typechecked Then user and wallet IDs are not assignable", () => {
    expect(userIsNotWallet).toBe(false)
    expect(walletIsNotUser).toBe(false)
  })
})
