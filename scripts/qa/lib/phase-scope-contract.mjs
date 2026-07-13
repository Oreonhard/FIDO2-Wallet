import { readFile, realpath } from "node:fs/promises"
import { basename, isAbsolute, resolve } from "node:path"
import process from "node:process"
import { CliError } from "./phase-scope-errors.mjs"
import { validateFinalGateRecord } from "./phase-scope-final-gate.mjs"
import { parseTaskSegments, validateChangedFiles } from "./phase-scope-paths.mjs"

export { CliError } from "./phase-scope-errors.mjs"

const SINGLETON_FLAGS = new Set([
  "--phase-plan",
  "--ledger",
  "--deny-original-ids",
  "--evidence",
  "--inject-denied-id",
])
const VALUE_FLAGS = new Set([...SINGLETON_FLAGS, "--require-before"])
const BOOL_FLAGS = new Set(["--self-test", "--help"])
const NON_PRODUCT_COMPLETION_EVENTS = new Set(["global-review-completed", "review-completed"])
const HISTORICAL_EVENTS = new Set(["AdversarialVerify", "DoneClaim"])
const EVENT_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/u
const BASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9-]*$/u
const SIMPLE_PATH_RE = /^(?:\.?[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/u

function requireValue(args, index, flag) {
  const value = args[index + 1]
  if (value === undefined || value.startsWith("--")) throw new CliError(`missing value for ${flag}`)
  if (value.length === 0 || value.includes("\0")) throw new CliError(`malformed value for ${flag}`)
  return value
}

function parseCsv(value, flag) {
  const ids = value.split(",").map((id) => id.trim())
  if (ids.some((id) => id.length === 0)) throw new CliError(`malformed ${flag}: empty id`)
  return ids
}

function parseRequirement(value) {
  const parts = value.split(":").map((part) => part.trim())
  if (parts.length !== 2 || parts[0].length === 0 || parts[1].length === 0) {
    throw new CliError("malformed --require-before: expected IDS:ID")
  }
  const before = parseCsv(parts[0], "--require-before")
  const after = parts[1]
  if (!BASE_ID_RE.test(after) || before.some((id) => !BASE_ID_RE.test(id))) {
    throw new CliError("malformed --require-before: invalid id")
  }
  if (new Set(before).size !== before.length)
    throw new CliError("malformed --require-before: duplicate before id")
  if (before.includes(after))
    throw new CliError("malformed --require-before: after id appears in before ids")
  return { before, after }
}

export function parseArgs(args) {
  const options = { denied: [], requirements: [], selfTest: false, help: false }
  const seenSingletons = new Set()
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index]
    if (BOOL_FLAGS.has(flag)) {
      options[flag === "--self-test" ? "selfTest" : "help"] = true
      continue
    }
    if (!VALUE_FLAGS.has(flag)) throw new CliError(`unknown flag: ${flag}`)
    if (SINGLETON_FLAGS.has(flag)) {
      if (seenSingletons.has(flag)) throw new CliError(`${flag} may be specified once`)
      seenSingletons.add(flag)
    }
    const value = requireValue(args, index, flag)
    index += 1
    if (flag === "--phase-plan") options.phasePlan = value
    else if (flag === "--ledger") options.ledger = value
    else if (flag === "--deny-original-ids") options.denied = parseCsv(value, flag)
    else if (flag === "--require-before") options.requirements.push(parseRequirement(value))
    else if (flag === "--evidence") options.evidence = value
    else if (flag === "--inject-denied-id") options.injectDeniedId = value
  }
  if (options.injectDeniedId !== undefined && !options.selfTest) {
    throw new CliError("--inject-denied-id is only valid with --self-test")
  }
  if (!options.selfTest && !options.help && (!options.phasePlan || !options.ledger)) {
    throw new CliError("--phase-plan and --ledger are required unless --self-test is used")
  }
  return options
}

function parsePlanIds(planText) {
  const ids = []
  for (const line of planText.split(/\r?\n/u)) {
    const match = /^- \[[ xX]\]\s+([A-Za-z0-9][A-Za-z0-9-]*)\./u.exec(line)
    if (match) ids.push(match[1])
  }
  if (ids.length === 0) throw new CliError("phase plan has no column-0 task IDs")
  return new Set(ids)
}

function derivePhaseId(planPath) {
  const filename = basename(planPath)
  const matches = [...filename.matchAll(/(?:^|-)phase-(\d+)(?=-|\.md$)/gu)]
  if (matches.length !== 1)
    throw new CliError(`selected phase plan filename must contain one phase ID: ${filename}`)
  return `phase-${matches[0][1]}`
}

function extractContractRoots(planText) {
  const roots = new Set()
  const pathRe =
    /(?:^|[\s`'",(])((?:\.?[A-Za-z0-9_.-]+\/)[A-Za-z0-9_./*-]+|README\.md|package\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|tsconfig\.base\.json|biome\.json|compose\.yaml|\.editorconfig|\.gitignore|\.node-version)(?=$|[\s`'",).;:])/gmu
  for (const match of planText.matchAll(pathRe)) {
    const root = match[1]
      .replace(/[*].*$/u, "")
      .replace(/[),.;:]+$/u, "")
      .replace(/\/$/u, "")
    if (root.length > 0 && !root.startsWith(".omo/plans") && root !== ".codegraph") roots.add(root)
  }
  return roots
}

function extractForbiddenRoots(planText) {
  const roots = new Set()
  const zeroFileFindRe = /test\s+-z\s+"\$\(find\s+(.+?)\s+-type\s+f(?:\s+2>\/dev\/null)?\s*\)"/gmu
  for (const match of planText.matchAll(zeroFileFindRe)) {
    for (const path of match[1].trim().split(/\s+/u)) {
      if (!SIMPLE_PATH_RE.test(path) || isAbsolute(path)) {
        throw new CliError(`malformed zero-file scope path: ${path}`)
      }
      roots.add(path.replace(/\/$/u, ""))
    }
  }
  return roots
}

function parseLedger(ledgerText) {
  const records = []
  const lines = ledgerText.split(/\r?\n/u)
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].trim()
    if (line.length === 0) continue
    try {
      const record = JSON.parse(line)
      if (record === null || Array.isArray(record) || typeof record !== "object") {
        throw new Error("record is not an object")
      }
      records.push({ ...record, __line: index + 1 })
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      throw new CliError(`malformed JSON at ledger line ${index + 1}: ${reason}`)
    }
  }
  return records
}

function assertEvent(event, line) {
  if (event === undefined) throw new CliError(`missing event at ledger line ${line}`)
  if (typeof event !== "string" || (!EVENT_RE.test(event) && !HISTORICAL_EVENTS.has(event)))
    throw new CliError(`invalid event at ledger line ${line}`)
}

function classifyEvent(event, line) {
  if (event === "DoneClaim") return "task-completed"
  if (event === "AdversarialVerify") return "non-product"
  if (event === "task-completed" || event === "remediation-completed") return event
  if (event === "final-gate-completed") return "final-gate"
  if (NON_PRODUCT_COMPLETION_EVENTS.has(event)) return "non-product"
  if (event.includes("completed") && event !== "task-not-completed") {
    throw new CliError(`unsupported completion event at ledger line ${line}: ${event}`)
  }
  return "auxiliary"
}

function resolveRecordPlan(record, workspaceRoot) {
  if (record.plan === undefined) throw new CliError(`missing plan at ledger line ${record.__line}`)
  if (typeof record.plan !== "string" || record.plan.length === 0 || record.plan.includes("\0")) {
    throw new CliError(`invalid plan at ledger line ${record.__line}`)
  }
  return resolve(workspaceRoot, record.plan)
}

async function validateRecords(records, contract, options, workspaceRoot) {
  const denied = new Set(options.denied)
  const selectedPlan = resolve(workspaceRoot, options.phasePlan)
  const selectedPlanIdentity = await realpath(selectedPlan)
  const selectedRecords = []
  for (const record of records) {
    const recordPlan = resolveRecordPlan(record, workspaceRoot)
    if (recordPlan === selectedPlan) {
      selectedRecords.push(record)
      continue
    }
    try {
      if ((await realpath(recordPlan)) === selectedPlanIdentity) selectedRecords.push(record)
    } catch (error) {
      if (
        !error ||
        typeof error !== "object" ||
        !("code" in error) ||
        (error.code !== "ENOENT" && error.code !== "ENOTDIR")
      ) {
        throw error
      }
    }
  }
  if (selectedRecords.length === 0) {
    throw new CliError(`no ledger records match selected phase plan: ${options.phasePlan}`)
  }
  const completionIndex = new Map()
  selectedRecords.forEach((record, index) => {
    const taskSegments = parseTaskSegments(record.task, record.__line)
    const id = taskSegments[0]
    assertEvent(record.event, record.__line)
    const eventKind = classifyEvent(record.event, record.__line)
    if (denied.has(record.task) || taskSegments.some((segment) => denied.has(segment)))
      throw new CliError(`denied task id in ledger line ${record.__line}: ${record.task}`)
    if (
      (eventKind === "task-completed" || /^phase-\d+$/u.test(id)) &&
      id !== contract.phaseId &&
      !contract.planIds.has(id)
    )
      throw new CliError(`out-of-plan task id in ledger line ${record.__line}: ${record.task}`)
    if (eventKind === "final-gate") validateFinalGateRecord(record, taskSegments, contract.planIds)
    validateChangedFiles(record, eventKind, contract.roots, contract.forbiddenRoots)
    if (eventKind === "task-completed" && !completionIndex.has(id)) completionIndex.set(id, index)
  })
  for (const requirement of options.requirements) {
    const afterIndex = completionIndex.get(requirement.after)
    if (afterIndex === undefined)
      throw new CliError(`required completion is missing: ${requirement.after}`)
    for (const beforeId of requirement.before) {
      const beforeIndex = completionIndex.get(beforeId)
      if (beforeIndex === undefined)
        throw new CliError(`required predecessor completion is missing: ${beforeId}`)
      if (beforeIndex >= afterIndex)
        throw new CliError(
          `bad completion order: ${beforeId} must complete before ${requirement.after}`,
        )
    }
  }
  return selectedRecords
}

export async function validateFiles(options, workspaceRoot = process.cwd()) {
  const selectedPlan = resolve(workspaceRoot, options.phasePlan)
  const planText = await readFile(selectedPlan, "utf8")
  const ledgerText = await readFile(resolve(workspaceRoot, options.ledger), "utf8")
  const contract = {
    phaseId: derivePhaseId(selectedPlan),
    planIds: parsePlanIds(planText),
    roots: extractContractRoots(planText),
    forbiddenRoots: extractForbiddenRoots(planText),
  }
  const records = parseLedger(ledgerText)
  const selectedRecords = await validateRecords(records, contract, options, workspaceRoot)
  return { planIds: contract.planIds, records: selectedRecords }
}
