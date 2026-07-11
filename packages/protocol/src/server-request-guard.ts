import { types } from "node:util"

export const FORBIDDEN_SERVER_SECRET_KEYS = [
  "prfOutput",
  "kek",
  "KEK",
  "rawDEK",
  "walletDEK",
  "walletPlaintext",
  "seed",
  "recoverySecret",
] as const

const FORBIDDEN_KEYS = new Set<string>(FORBIDDEN_SERVER_SECRET_KEYS)
const MAX_DEPTH = 32
const MAX_VISITED_NODES = 4_096
const MAX_OWN_PROPERTIES = 8_192
const MAX_STRING_CODE_UNITS = 4 * 1024 * 1024

export type ServerRequestGuardIssue = {
  readonly code: "forbidden_server_secret" | "non_plain_input" | "request_too_complex"
  readonly path: string
  readonly zodPath: readonly (string | number)[]
}

type ScanFrame = {
  readonly value: unknown
  readonly path: string
  readonly zodPath: readonly (string | number)[]
  readonly depth: number
}

type ScanBudget = {
  visitedNodes: number
  ownProperties: number
  stringCodeUnits: number
}

function requestTooComplexIssue(): ServerRequestGuardIssue {
  return { code: "request_too_complex", path: "$", zodPath: [] }
}

function nonPlainIssue(frame: ScanFrame): ServerRequestGuardIssue {
  return { code: "non_plain_input", path: frame.path, zodPath: frame.zodPath }
}

function childFrame(parent: ScanFrame, key: string, isArray: boolean, value: unknown): ScanFrame {
  const arrayIndex = isArray && /^(0|[1-9]\d*)$/u.test(key) ? Number(key) : key
  return {
    value,
    path: parent.path === "$" ? `$.${key}` : `${parent.path}.${key}`,
    zodPath: [...parent.zodPath, arrayIndex],
    depth: parent.depth + (value !== null && typeof value === "object" ? 1 : 0),
  }
}

function consumeString(budget: ScanBudget, value: string): ServerRequestGuardIssue | undefined {
  budget.stringCodeUnits += value.length
  return budget.stringCodeUnits > MAX_STRING_CODE_UNITS ? requestTooComplexIssue() : undefined
}

function ownPropertyNames(value: object, isArray: boolean): readonly string[] | undefined {
  try {
    if (Object.getOwnPropertySymbols(value).length > 0) return undefined
    return Object.getOwnPropertyNames(value).filter((key) => !(isArray && key === "length"))
  } catch {
    return undefined
  }
}

function exceedsArrayLengthBudget(value: object): boolean {
  return Array.isArray(value) && value.length > MAX_OWN_PROPERTIES
}

function inspectContainer(
  frame: ScanFrame,
  seen: WeakSet<object>,
  budget: ScanBudget,
  worklist: ScanFrame[],
): ServerRequestGuardIssue | undefined {
  const value = frame.value
  if (value === null || typeof value !== "object") return undefined
  budget.visitedNodes += 1
  if (frame.depth > MAX_DEPTH || budget.visitedNodes > MAX_VISITED_NODES) {
    return requestTooComplexIssue()
  }
  if (seen.has(value) || types.isProxy(value)) return nonPlainIssue(frame)

  let isArray: boolean
  let prototype: object | null
  try {
    isArray = Array.isArray(value)
    prototype = Object.getPrototypeOf(value)
  } catch {
    return nonPlainIssue(frame)
  }
  if (!isArray && prototype !== Object.prototype && prototype !== null) return nonPlainIssue(frame)
  if (isArray && exceedsArrayLengthBudget(value)) return requestTooComplexIssue()

  const keys = ownPropertyNames(value, isArray)
  if (keys === undefined) return nonPlainIssue(frame)
  budget.ownProperties += keys.length
  if (budget.ownProperties > MAX_OWN_PROPERTIES) return requestTooComplexIssue()
  seen.add(value)

  const children: ScanFrame[] = []
  for (const key of keys) {
    const stringIssue = consumeString(budget, key)
    if (stringIssue !== undefined) return stringIssue
    const child = childFrame(frame, key, isArray, undefined)
    if (FORBIDDEN_KEYS.has(key)) {
      return { code: "forbidden_server_secret", path: child.path, zodPath: child.zodPath }
    }
    let descriptor: PropertyDescriptor | undefined
    try {
      descriptor = Object.getOwnPropertyDescriptor(value, key)
    } catch {
      return nonPlainIssue(child)
    }
    if (descriptor === undefined || !("value" in descriptor)) return nonPlainIssue(child)
    children.push(childFrame(frame, key, isArray, descriptor.value))
  }
  for (let index = children.length - 1; index >= 0; index -= 1) {
    const child = children[index]
    if (child !== undefined) worklist.push(child)
  }
  return undefined
}

export function findServerRequestGuardIssue(value: unknown): ServerRequestGuardIssue | undefined {
  const worklist: ScanFrame[] = [{ value, path: "$", zodPath: [], depth: 1 }]
  const seen = new WeakSet<object>()
  const budget: ScanBudget = { visitedNodes: 0, ownProperties: 0, stringCodeUnits: 0 }

  try {
    while (worklist.length > 0) {
      const frame = worklist.pop()
      if (frame === undefined) continue
      if (typeof frame.value === "string") {
        const issue = consumeString(budget, frame.value)
        if (issue !== undefined) return issue
        continue
      }
      const issue = inspectContainer(frame, seen, budget, worklist)
      if (issue !== undefined) return issue
    }
  } catch {
    return { code: "non_plain_input", path: "$", zodPath: [] }
  }
  return undefined
}
