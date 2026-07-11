import { z } from "zod"

export const ProtocolErrorCodeSchema = z.enum([
  "invalid_base64url",
  "invalid_json",
  "non_canonical_json",
  "forbidden_server_secret",
  "non_plain_input",
  "request_too_complex",
  "invalid_api_payload",
])
export type ProtocolErrorCode = z.infer<typeof ProtocolErrorCodeSchema>

export type ProtocolErrorInput = {
  readonly code: ProtocolErrorCode
  readonly path?: string
}

export class ProtocolError extends Error {
  readonly name = "ProtocolError"
  readonly code: ProtocolErrorCode
  readonly path: string | undefined

  constructor(input: ProtocolErrorInput) {
    super(input.path ? `${input.code} at ${input.path}` : input.code)
    this.code = input.code
    this.path = input.path
  }
}
