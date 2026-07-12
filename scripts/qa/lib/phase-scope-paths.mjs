import { isAbsolute } from "node:path"
import { CliError } from "./phase-scope-errors.mjs"

const BASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9-]*$/u
const SUFFIX_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/u

function isWithin(path, root) {
  return path === root || path.startsWith(`${root}/`)
}

export function parseTaskSegments(task, line) {
  if (task === undefined) throw new CliError(`missing task at ledger line ${line}`)
  if (
    typeof task !== "string" ||
    task.length === 0 ||
    /\s/u.test(task) ||
    task.includes("\0") ||
    task.includes("\\")
  ) {
    throw new CliError(`invalid task at ledger line ${line}`)
  }
  const segments = task.split("/")
  const [id, ...suffixes] = segments
  const badSuffix = suffixes.some((part) => part === "." || part === ".." || !SUFFIX_RE.test(part))
  if (!BASE_ID_RE.test(id) || badSuffix) throw new CliError(`invalid task at ledger line ${line}`)
  return segments
}

export function validateChangedFiles(record, eventKind, contractRoots, forbiddenRoots) {
  if (record.changed_files === undefined) {
    if (eventKind === "task-completed")
      throw new CliError(
        `task-completed requires changed_files array at ledger line ${record.__line}`,
      )
    if (eventKind === "remediation-completed")
      throw new CliError(
        `remediation-completed requires non-empty changed_files array at ledger line ${record.__line}`,
      )
    return
  }
  if (!Array.isArray(record.changed_files))
    throw new CliError(`changed_files must be an array at ledger line ${record.__line}`)
  if (eventKind === "remediation-completed" && record.changed_files.length === 0) {
    throw new CliError(
      `remediation-completed requires non-empty changed_files array at ledger line ${record.__line}`,
    )
  }
  for (const path of record.changed_files)
    assertChangedFile(path, contractRoots, forbiddenRoots, record.__line)
}

export function assertChangedFile(path, contractRoots, forbiddenRoots, line) {
  if (typeof path !== "string" || path.length === 0)
    throw new CliError(`invalid changed_files entry at line ${line}`)
  if (path.includes("\0") || path.includes("\\") || isAbsolute(path))
    throw new CliError(`escaping changed_files path at line ${line}: ${path}`)
  const normalizedPath = path.endsWith("/") ? path.slice(0, -1) : path
  if (normalizedPath.split("/").some((part) => part === "" || part === "." || part === "..")) {
    throw new CliError(`escaping changed_files path at line ${line}: ${path}`)
  }
  if (
    normalizedPath === ".codegraph" ||
    normalizedPath.startsWith(".codegraph/") ||
    normalizedPath === ".omo/plans" ||
    normalizedPath.startsWith(".omo/plans/")
  ) {
    throw new CliError(`out-of-contract changed_files path at line ${line}: ${path}`)
  }
  if ([...forbiddenRoots].some((root) => isWithin(normalizedPath, root))) {
    throw new CliError(`forbidden changed_files path at line ${line}: ${path}`)
  }
  if (![...contractRoots].some((root) => isWithin(normalizedPath, root))) {
    throw new CliError(`out-of-contract changed_files path at line ${line}: ${path}`)
  }
}
