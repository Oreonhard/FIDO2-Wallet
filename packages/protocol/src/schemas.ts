import { z } from "zod"
import {
  CredentialDescriptorSchema,
  KeyWrappingSchema,
  WalletCiphertextSchema,
} from "./crypto-schemas.ts"
import { CredentialIdSchema, WalletIdSchema } from "./ids.ts"
import {
  DeviceNameSchema,
  EmptyRequestSchema,
  nonemptyReadonlyArray,
  PrfCapabilityStatusSchema,
  RpIdSchema,
  RpNameSchema,
  readonlyArray,
  Sha256Base64UrlSchema,
  serverRequest,
  strictObject,
  UserDisplayNameSchema,
  UserEmailSchema,
  UserVerificationSchema,
  WebAuthnBinarySchema,
} from "./schema-primitives.ts"
import { AssertionResponseSchema, RegistrationResponseSchema } from "./webauthn-schemas.ts"

const PrfInputSchema = strictObject({ first: Sha256Base64UrlSchema })
export const PrfInputsByCredentialSchema = z
  .record(CredentialIdSchema, PrfInputSchema)
  .superRefine((value, context) => {
    const count = Object.keys(value).length
    if (count >= 1 && count <= 32) return
    context.addIssue({ code: "custom", message: "expected 1 to 32 credential PRF inputs" })
  })
  .readonly()

export const PrfOptionsResponseSchema = strictObject({
  challenge: WebAuthnBinarySchema,
  allowCredentials: nonemptyReadonlyArray(CredentialDescriptorSchema),
  userVerification: UserVerificationSchema,
  prfInputsByCredential: PrfInputsByCredentialSchema,
}).superRefine((value, context) => {
  const allowedIds = value.allowCredentials.map((credential) => credential.id)
  const uniqueAllowedIds = new Set<string>(allowedIds)
  const inputIds = Object.keys(value.prfInputsByCredential)
  const exactSet =
    uniqueAllowedIds.size === allowedIds.length &&
    uniqueAllowedIds.size === inputIds.length &&
    inputIds.every((credentialId) => uniqueAllowedIds.has(credentialId))
  if (exactSet) return
  context.addIssue({
    code: "custom",
    path: ["prfInputsByCredential"],
    message: "PRF inputs must exactly match unique allowed credential IDs",
  })
})

export const WalletInitRequestSchema = serverRequest({
  purpose: z.literal("wallet_create"),
  deviceName: DeviceNameSchema,
})

export const WalletRegistrationOptionsSchema = strictObject({
  challenge: WebAuthnBinarySchema,
  rp: strictObject({ id: RpIdSchema, name: RpNameSchema }),
  user: strictObject({
    id: WebAuthnBinarySchema,
    name: UserEmailSchema,
    displayName: UserDisplayNameSchema,
  }),
  pubKeyCredParams: nonemptyReadonlyArray(
    strictObject({
      type: z.literal("public-key"),
      alg: z.union([z.literal(-7), z.literal(-8)]),
    }),
  ),
  timeout: z.number().int().positive().max(600_000),
  attestation: z.literal("none"),
  excludeCredentials: readonlyArray(CredentialDescriptorSchema),
  authenticatorSelection: strictObject({
    residentKey: z.literal("required"),
    requireResidentKey: z.literal(true),
    userVerification: UserVerificationSchema,
  }),
  extensions: strictObject({ prf: strictObject({}) }),
})

export const WalletInitResponseSchema = strictObject({
  walletId: WalletIdSchema,
  walletVersion: z.literal(1),
  serverRandom: Sha256Base64UrlSchema,
  registrationOptions: WalletRegistrationOptionsSchema,
})

export const RegistrationVerifyRequestSchema = serverRequest({
  walletId: WalletIdSchema,
  deviceName: DeviceNameSchema,
  registrationResponse: RegistrationResponseSchema,
  clientObservedPrfEnabled: z.boolean(),
})

export const RegistrationVerifyResponseSchema = strictObject({
  credentialId: CredentialIdSchema,
  registered: z.literal(true),
  prfCapabilityStatus: PrfCapabilityStatusSchema,
})

export const PrfSelfTestOptionsRequestSchema = EmptyRequestSchema
export const PrfSelfTestOptionsResponseSchema = PrfOptionsResponseSchema

export const PrfSelfTestVerifyRequestSchema = serverRequest({
  credentialId: CredentialIdSchema,
  assertionResponse: AssertionResponseSchema,
})

export const PrfSelfTestVerifyResponseSchema = strictObject({
  verified: z.literal(true),
  credentialId: CredentialIdSchema,
})

export const WalletCompleteRequestSchema = serverRequest({
  ...WalletCiphertextSchema,
  keyWrapping: KeyWrappingSchema,
})

export const WalletCompleteResponseSchema = strictObject({
  walletId: WalletIdSchema,
  created: z.literal(true),
  walletVersion: z.number().int().positive(),
})

export const UnlockOptionsRequestSchema = EmptyRequestSchema
export const UnlockOptionsResponseSchema = PrfOptionsResponseSchema

export const UnlockVerifyRequestSchema = serverRequest({
  credentialId: CredentialIdSchema,
  assertionResponse: AssertionResponseSchema,
})

export const UnlockVerifyResponseSchema = strictObject({
  verified: z.literal(true),
  walletId: WalletIdSchema,
  ...WalletCiphertextSchema,
  keyWrapping: KeyWrappingSchema,
})

export type WalletInitRequest = z.infer<typeof WalletInitRequestSchema>
export type WalletRegistrationOptions = z.infer<typeof WalletRegistrationOptionsSchema>
export type WalletInitResponse = z.infer<typeof WalletInitResponseSchema>
export type RegistrationVerifyRequest = z.infer<typeof RegistrationVerifyRequestSchema>
export type RegistrationVerifyResponse = z.infer<typeof RegistrationVerifyResponseSchema>
export type PrfSelfTestOptionsRequest = z.infer<typeof PrfSelfTestOptionsRequestSchema>
export type PrfSelfTestOptionsResponse = z.infer<typeof PrfSelfTestOptionsResponseSchema>
export type PrfSelfTestVerifyRequest = z.infer<typeof PrfSelfTestVerifyRequestSchema>
export type PrfSelfTestVerifyResponse = z.infer<typeof PrfSelfTestVerifyResponseSchema>
export type WalletCompleteRequest = z.infer<typeof WalletCompleteRequestSchema>
export type WalletCompleteResponse = z.infer<typeof WalletCompleteResponseSchema>
export type UnlockOptionsRequest = z.infer<typeof UnlockOptionsRequestSchema>
export type UnlockOptionsResponse = z.infer<typeof UnlockOptionsResponseSchema>
export type UnlockVerifyRequest = z.infer<typeof UnlockVerifyRequestSchema>
export type UnlockVerifyResponse = z.infer<typeof UnlockVerifyResponseSchema>
