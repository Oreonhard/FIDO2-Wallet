import { describe, expect, it } from "vitest"
import {
  BoundedTokenSchema,
  CanonicalJsonStringSchema,
  ChallengeIdSchema,
  CredentialIdSchema,
  DekIdSchema,
  DeviceNameSchema,
  KdfInfoSchema,
  PairingIdSchema,
  RpIdSchema,
  RpNameSchema,
  UserDisplayNameSchema,
  UserEmailSchema,
  UserIdSchema,
  WalletIdSchema,
} from "../src/index.ts"

const EXPECTED_STRING_LIMITS = {
  canonicalJson: 65_536,
  deviceName: 128,
  id: 128,
  kdfInfo: 512,
  opaqueToken: 4_096,
  rpId: 253,
  rpName: 128,
  userName: 320,
} as const

const {
  canonicalJson: CANONICAL_JSON_MAX,
  deviceName: DEVICE_NAME_MAX,
  id: ID_MAX,
  kdfInfo: KDF_INFO_MAX,
  opaqueToken: TOKEN_MAX,
  rpId: RP_ID_MAX,
  rpName: RP_NAME_MAX,
  userName: USER_NAME_MAX,
} = EXPECTED_STRING_LIMITS

type StringSchema = {
  safeParse(value: unknown): { readonly success: boolean }
}

type StringBoundaryCase = {
  readonly label: string
  readonly schema: StringSchema
  readonly valid: string
  readonly atMax: string
  readonly overMax: string
  readonly million: string
}

function expectStringBoundary(boundary: StringBoundaryCase): void {
  expect(boundary.schema.safeParse(boundary.valid).success, `${boundary.label} valid`).toBe(true)
  expect(boundary.schema.safeParse(boundary.atMax).success, `${boundary.label} max`).toBe(true)
  expect(boundary.schema.safeParse(boundary.overMax).success, `${boundary.label} max+1`).toBe(false)
  expect(boundary.schema.safeParse(boundary.million).success, `${boundary.label} million`).toBe(
    false,
  )
}

describe("direct ID and public text bounds", () => {
  it("Given every branded string ID When parsed directly Then total length 128 passes and 129 or one million fails", () => {
    const ids = [
      { label: "user", prefix: "user_", schema: UserIdSchema },
      { label: "wallet", prefix: "wallet_", schema: WalletIdSchema },
      { label: "credential", prefix: "cred_", schema: CredentialIdSchema },
      { label: "dek", prefix: "dek_", schema: DekIdSchema },
      { label: "pairing", prefix: "pair_", schema: PairingIdSchema },
      { label: "challenge", prefix: "challenge_", schema: ChallengeIdSchema },
    ] as const

    for (const id of ids) {
      const atMax = `${id.prefix}${"a".repeat(ID_MAX - id.prefix.length)}`
      expect(id.schema.safeParse(`${id.prefix}123`).success, `${id.label} valid`).toBe(true)
      expect(id.schema.safeParse(atMax).success, `${id.label} max`).toBe(true)
      expect(id.schema.safeParse(`${atMax}a`).success, `${id.label} max+1`).toBe(false)
      expect(
        id.schema.safeParse(`${id.prefix}${"a".repeat(1_000_000 - id.prefix.length)}`).success,
        `${id.label} million`,
      ).toBe(false)
    }
  })

  it("Given exported standalone text schemas When parsed directly Then named maxima are enforced", () => {
    const canonicalAtMax = `"${"a".repeat(CANONICAL_JSON_MAX - 2)}"`
    const cases: readonly StringBoundaryCase[] = [
      {
        label: "opaque token",
        schema: BoundedTokenSchema,
        valid: "token_123",
        atMax: "t".repeat(TOKEN_MAX),
        overMax: "t".repeat(TOKEN_MAX + 1),
        million: "t".repeat(1_000_000),
      },
      {
        label: "device name",
        schema: DeviceNameSchema,
        valid: "iPhone 16 Pro",
        atMax: "d".repeat(DEVICE_NAME_MAX),
        overMax: "d".repeat(DEVICE_NAME_MAX + 1),
        million: "d".repeat(1_000_000),
      },
      {
        label: "KDF info",
        schema: KdfInfoSchema,
        valid: "wallet-kek:v1",
        atMax: "k".repeat(KDF_INFO_MAX),
        overMax: "k".repeat(KDF_INFO_MAX + 1),
        million: "k".repeat(1_000_000),
      },
      {
        label: "canonical JSON",
        schema: CanonicalJsonStringSchema,
        valid: '{"a":1}',
        atMax: canonicalAtMax,
        overMax: `${canonicalAtMax} `,
        million: `"${"a".repeat(999_998)}"`,
      },
    ]
    for (const boundary of cases) expectStringBoundary(boundary)
  })

  it("Given exported user text schemas When parsed directly Then email and display name cap at 320", () => {
    const emailAtMax = `${"a".repeat(USER_NAME_MAX - 5)}@a.co`
    const displayAtMax = "u".repeat(USER_NAME_MAX)
    expect(emailAtMax).toHaveLength(USER_NAME_MAX)

    expect(UserEmailSchema.safeParse("user@example.com").success).toBe(true)
    expect(UserEmailSchema.safeParse(emailAtMax).success).toBe(true)
    expect(UserEmailSchema.safeParse(`${emailAtMax}a`).success).toBe(false)
    expect(UserEmailSchema.safeParse(`${"a".repeat(999_995)}@a.co`).success).toBe(false)
    expect(UserDisplayNameSchema.safeParse("User").success).toBe(true)
    expect(UserDisplayNameSchema.safeParse(displayAtMax).success).toBe(true)
    expect(UserDisplayNameSchema.safeParse(`${displayAtMax}a`).success).toBe(false)
    expect(UserDisplayNameSchema.safeParse("u".repeat(1_000_000)).success).toBe(false)
  })

  it("Given exported RP text schemas When parsed directly Then domain and name retain explicit maxima", () => {
    expect(RpIdSchema.safeParse("example.com").success).toBe(true)
    expect(RpIdSchema.safeParse("r".repeat(RP_ID_MAX)).success).toBe(true)
    expect(RpIdSchema.safeParse("r".repeat(RP_ID_MAX + 1)).success).toBe(false)
    expect(RpNameSchema.safeParse("Wallet").success).toBe(true)
    expect(RpNameSchema.safeParse("r".repeat(RP_NAME_MAX)).success).toBe(true)
    expect(RpNameSchema.safeParse("r".repeat(RP_NAME_MAX + 1)).success).toBe(false)
  })
})
