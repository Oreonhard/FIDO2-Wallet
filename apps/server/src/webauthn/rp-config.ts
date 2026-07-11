import { z } from "zod"

const RpIdSchema = z
  .string()
  .min(1)
  .max(253)
  .regex(
    /^(?:localhost|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)$/u,
  )

const OriginSchema = z.string().refine(isExactWebOrigin, "origin must be an exact HTTP(S) origin")

const RpConfigSchema = z
  .strictObject({
    rpName: z.string().trim().min(1).max(100),
    rpIds: z.array(RpIdSchema).min(1).max(8),
    origins: z.array(OriginSchema).min(1).max(16),
  })
  .refine((value) => new Set(value.rpIds).size === value.rpIds.length, "RP IDs must be unique")
  .refine((value) => new Set(value.origins).size === value.origins.length, "origins must be unique")
  .readonly()

export type RpConfig = z.infer<typeof RpConfigSchema>

export function createRpConfig(input: unknown): RpConfig {
  return RpConfigSchema.parse(input)
}

function isExactWebOrigin(value: string): boolean {
  if (!URL.canParse(value)) return false
  const url = new URL(value)
  if (url.origin !== value) return false
  if (url.protocol === "https:") return true
  return url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1")
}
