import { types } from "node:util"
import { ProtocolError } from "./errors.ts"
import {
  FORBIDDEN_SERVER_SECRET_KEYS,
  findServerRequestGuardIssue,
} from "./server-request-guard.ts"

export { FORBIDDEN_SERVER_SECRET_KEYS } from "./server-request-guard.ts"

const FORBIDDEN_KEYS = new Set<string>(FORBIDDEN_SERVER_SECRET_KEYS)
const REDACTED_SECRET = "[REDACTED:forbidden-secret]"
const REDACTED_UNSAFE = "[REDACTED:unsafe-input]"

type ContainerSnapshot = {
  readonly isArray: boolean
  readonly descriptors: Readonly<Record<string, PropertyDescriptor>>
}

function snapshotPlainContainer(value: object): ContainerSnapshot | undefined {
  try {
    if (types.isProxy(value)) return undefined
    const isArray = Array.isArray(value)
    const prototype = Object.getPrototypeOf(value)
    if (!isArray && prototype !== Object.prototype && prototype !== null) return undefined
    if (Object.getOwnPropertySymbols(value).length > 0) return undefined
    return { isArray, descriptors: Object.getOwnPropertyDescriptors(value) }
  } catch {
    return undefined
  }
}

export function assertNoForbiddenServerSecrets(value: unknown): void {
  const issue = findServerRequestGuardIssue(value)
  if (issue !== undefined) throw new ProtocolError(issue)
}

function redactDescriptor(
  key: string,
  descriptor: PropertyDescriptor,
  seen: WeakSet<object>,
): unknown {
  if (FORBIDDEN_KEYS.has(key)) return REDACTED_SECRET
  return "value" in descriptor ? redactValue(descriptor.value, seen) : REDACTED_UNSAFE
}

function redactValue(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null) return null
  if (typeof value === "string" || typeof value === "boolean") return value
  if (typeof value === "number") return Number.isFinite(value) ? value : REDACTED_UNSAFE
  if (typeof value !== "object") return REDACTED_UNSAFE
  if (seen.has(value)) return REDACTED_UNSAFE
  const snapshot = snapshotPlainContainer(value)
  if (snapshot === undefined) return REDACTED_UNSAFE
  seen.add(value)

  const keys = Object.keys(snapshot.descriptors)
    .filter((key) => !(snapshot.isArray && key === "length"))
    .sort()
  if (snapshot.isArray) {
    return keys.map((key) => {
      const descriptor = snapshot.descriptors[key]
      return descriptor === undefined ? REDACTED_UNSAFE : redactDescriptor(key, descriptor, seen)
    })
  }

  return Object.fromEntries(
    keys.map((key): readonly [string, unknown] => {
      const descriptor = snapshot.descriptors[key]
      return [
        key,
        descriptor === undefined ? REDACTED_UNSAFE : redactDescriptor(key, descriptor, seen),
      ]
    }),
  )
}

export function redactForbiddenServerSecrets(value: unknown): unknown {
  try {
    return redactValue(value, new WeakSet<object>())
  } catch {
    return REDACTED_UNSAFE
  }
}
