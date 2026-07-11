import { z } from "zod"

function databaseId(prefix: string) {
  return z
    .string()
    .max(128)
    .regex(new RegExp(`^${prefix}[A-Za-z0-9_-]+$`, "u"))
}

export const DatabaseIdSchemas = {
  authSession: databaseId("session_").brand("AuthSessionId"),
  keyWrapping: databaseId("wrapping_").brand("KeyWrappingId"),
  recoveryWrapping: databaseId("recovery_wrapping_").brand("RecoveryWrappingId"),
  recoveryKey: databaseId("recovery_").brand("RecoveryKeyId"),
  auditEvent: databaseId("audit_").brand("AuditEventId"),
} as const

export type AuthSessionId = z.infer<typeof DatabaseIdSchemas.authSession>
export type KeyWrappingId = z.infer<typeof DatabaseIdSchemas.keyWrapping>
export type RecoveryWrappingId = z.infer<typeof DatabaseIdSchemas.recoveryWrapping>
export type RecoveryKeyId = z.infer<typeof DatabaseIdSchemas.recoveryKey>
export type AuditEventId = z.infer<typeof DatabaseIdSchemas.auditEvent>
