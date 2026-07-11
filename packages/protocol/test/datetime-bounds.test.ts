import { describe, expect, it } from "vitest"
import { IsoDateTimeSchema, TransactionReauthEventsRequestSchema } from "../src/index.ts"
import { CONTRACT_FIXTURES } from "./contract-fixtures.ts"

describe("bounded RFC3339 datetime contract", () => {
  it("Given existing Z and maximum precision offset examples When parsed Then both pass", () => {
    const existing = "2026-07-10T12:00:00.000Z"
    const offsetEdge = "2026-07-10T12:00:00.123456789+14:00"
    expect(existing).toHaveLength(24)
    expect(offsetEdge).toHaveLength(35)

    expect(IsoDateTimeSchema.parse(existing)).toBe(existing)
    expect(IsoDateTimeSchema.parse(offsetEdge)).toBe(offsetEdge)
  })

  it("Given excessive fractional precision When parsed Then 10, 1000, and one million digits fail", () => {
    for (const digits of [10, 1_000, 1_000_000]) {
      const value = `2026-07-10T12:00:00.${"1".repeat(digits)}Z`
      expect(IsoDateTimeSchema.safeParse(value).success, `${digits} digits`).toBe(false)
      expect(
        TransactionReauthEventsRequestSchema.safeParse({
          ...CONTRACT_FIXTURES.transactionReauthEvents.request,
          reauthenticatedAt: value,
        }).success,
        `${digits} digits request`,
      ).toBe(false)
    }
  })
})
