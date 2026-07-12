import { isAbsolute } from "node:path"
import { CliError } from "./phase-scope-errors.mjs"

const FINAL_GATE_TASKS = new Set(["P05-F1", "P05-F2", "P05-F3", "P05-F4"])

function assertRelativePath(value, line) {
  if (typeof value !== "string" || value.length === 0) {
    throw new CliError(`final-gate-completed requires artifact at ledger line ${line}`)
  }
  if (value.includes("\0") || value.includes("\\") || isAbsolute(value)) {
    throw new CliError(`invalid final-gate-completed artifact at ledger line ${line}`)
  }
  if (value.split("/").some((part) => part === "" || part === "." || part === "..")) {
    throw new CliError(`invalid final-gate-completed artifact at ledger line ${line}`)
  }
}

function assertCleanup(value, line) {
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.some((entry) => typeof entry !== "string" || entry.length === 0)
  ) {
    throw new CliError(`final-gate-completed requires cleanup receipt at ledger line ${line}`)
  }
}

export function validateFinalGateRecord(record, taskSegments, planIds) {
  if (
    taskSegments.length !== 1 ||
    !FINAL_GATE_TASKS.has(record.task) ||
    !planIds.has(record.task)
  ) {
    throw new CliError(
      `final-gate-completed requires exact plan-declared P05-F1..P05-F4 task at ledger line ${record.__line}: ${record.task}`,
    )
  }
  if (record.verdict !== "confirmed") {
    throw new CliError(
      `final-gate-completed requires verdict=confirmed at ledger line ${record.__line}`,
    )
  }
  assertRelativePath(record.artifact, record.__line)
  assertCleanup(record.cleanup, record.__line)
}
