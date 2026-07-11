import { z } from "zod"
import {
  PublicKeyCredentialTypeSchema,
  readonlyArray,
  strictObject,
  WebAuthnBinarySchema,
} from "./schema-primitives.ts"

const AuthenticatorAttachmentSchema = z.enum(["platform", "cross-platform"])
const TransportSchema = z.enum(["ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb"])

const ClientExtensionResultsSchema = strictObject({
  appid: z.boolean().optional(),
  appidExclude: z.boolean().optional(),
  credProps: strictObject({ rk: z.boolean().optional() }).optional(),
  hmacCreateSecret: z.boolean().optional(),
  largeBlob: strictObject({
    supported: z.boolean().optional(),
    written: z.boolean().optional(),
  }).optional(),
  prf: strictObject({ enabled: z.boolean().optional() }).optional(),
})

const AssertionResponseDataSchema = strictObject({
  clientDataJSON: WebAuthnBinarySchema,
  authenticatorData: WebAuthnBinarySchema,
  signature: WebAuthnBinarySchema,
  userHandle: WebAuthnBinarySchema.optional(),
})

const RegistrationResponseDataSchema = strictObject({
  clientDataJSON: WebAuthnBinarySchema,
  attestationObject: WebAuthnBinarySchema,
  authenticatorData: WebAuthnBinarySchema.optional(),
  transports: readonlyArray(TransportSchema).optional(),
  publicKey: WebAuthnBinarySchema.optional(),
  publicKeyAlgorithm: z.union([z.literal(-7), z.literal(-8)]).optional(),
})

const WebAuthnEnvelopeShape = {
  id: WebAuthnBinarySchema,
  rawId: WebAuthnBinarySchema,
  type: PublicKeyCredentialTypeSchema,
  authenticatorAttachment: AuthenticatorAttachmentSchema.optional(),
  clientExtensionResults: ClientExtensionResultsSchema.optional(),
}

export const AssertionResponseSchema = strictObject({
  ...WebAuthnEnvelopeShape,
  response: AssertionResponseDataSchema,
})

export const RegistrationResponseSchema = strictObject({
  ...WebAuthnEnvelopeShape,
  response: RegistrationResponseDataSchema,
})
