import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { promisify } from "node:util"
import { ReviewError, sha256 } from "../../final-review-contract.mjs"
import {
  CLASS_COMMANDS,
  CLASSES,
  GENERATED_BY,
  SCHEMA_VERSION,
  validateManualQaReceipt,
} from "../../lib/manual-qa-manifest.mjs"

const execFileAsync = promisify(execFile)
const c = (id, argv, marker, result = "PASS", exit = 0) => ({ id, argv, marker, result, exit })
const COMMANDS = [
  c("secret-scan", ["./scripts/qa/secret-scan.sh", "--evidence"], "SECRET_SCAN_OK"),
  c(
    "assert-no-prf-output-api",
    ["node", "./scripts/qa/assert-no-prf-output-api.mjs"],
    "PRF_OUTPUT_API_OK",
  ),
  c("db-only-attacker", ["./scripts/qa/db-only-attacker.sh", "--evidence"], "DB_ONLY_ATTACKER_OK"),
  c(
    "final-review-self-test",
    ["node", "scripts/qa/final-review.mjs", "--self-test"],
    "FINAL_REVIEW_SELF_TEST_OK",
  ),
  c(
    "injected-secret-negative",
    ["./scripts/qa/secret-scan.sh", "--evidence"],
    "SECRET_SCAN_REJECTED",
    "REJECTED",
    1,
  ),
]

export async function withRoot(action) {
  const root = await mkdtemp(path.join(tmpdir(), "final-review-contract-"))
  try {
    return await action(root)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

export async function writeEvidence(root, id, marker, result) {
  const file = path.join(root, `${id}.txt`)
  const body = `# ${id}\nmarker=${marker}\nunique=${id}\nRESULT=${result}\n`
  await writeFile(file, body)
  return { file, digest: sha256(body) }
}

export async function validRecords(root) {
  const records = []
  for (const command of COMMANDS) {
    const { file, digest } = await writeEvidence(root, command.id, command.marker, command.result)
    const argv = command.argv.at(-1) === "--evidence" ? [...command.argv, file] : command.argv
    const isNegative = command.id === "injected-secret-negative"
    const stderr = isNegative ? `${command.marker} findings=1` : ""
    const stdout = isNegative ? "" : `${command.marker} ok`
    records.push({
      id: command.id,
      argv,
      env: isNegative ? { ULW_INJECT_FORBIDDEN_SECRET: "1" } : {},
      expected_exit: command.exit === 0 ? "zero" : "nonzero",
      expected_result: command.result,
      result: command.result,
      evidence_result: command.result,
      exit_code: command.exit,
      stdout,
      stderr,
      stdout_sha256: sha256(stdout),
      stderr_sha256: sha256(stderr),
      evidence: file,
      evidence_sha256: digest,
    })
  }
  return records
}

export function receipt(records, classes = [...CLASSES], fields = {}) {
  const generatedBy = fields.generatedBy === undefined ? GENERATED_BY : fields.generatedBy
  const schema = fields.schema === undefined ? SCHEMA_VERSION : fields.schema
  const byId = new Map(records.map((record) => [record.id, record]))
  const classLines = classes.map((name) => {
    const command = byId.get(CLASS_COMMANDS[name] ?? "final-review-self-test") ?? records[0]
    return `class=${JSON.stringify({ name, result: "PASS", command_id: command.id, evidence_sha256: command.evidence_sha256 })}`
  })
  return [
    "# Todo18 security QA structured receipt",
    generatedBy === null ? "" : `generated_by=${generatedBy}`,
    schema === null ? "" : `schema_version=${schema}`,
    ...records.map((record) => `command=${JSON.stringify(record)}`),
    ...classLines,
    "RESULT=PASS",
    "",
  ]
    .filter((line) => line !== "")
    .join("\n")
}

export async function rejectReason(root, mutate, reason) {
  const records = await validRecords(root)
  const input = await mutate(records)
  await assert.rejects(
    () => validateManualQaReceipt(input, root),
    (error) => {
      assert.equal(error instanceof ReviewError && error.message, reason)
      return true
    },
  )
}

export async function runFinalReview(args) {
  try {
    const result = await execFileAsync(process.execPath, ["scripts/qa/final-review.mjs", ...args], {
      timeout: 10_000,
    })
    return { exitCode: 0, output: `${result.stdout}${result.stderr}` }
  } catch (error) {
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      "stdout" in error &&
      "stderr" in error
    ) {
      return {
        exitCode: typeof error.code === "number" ? error.code : 1,
        output: `${error.stdout}${error.stderr}`,
      }
    }
    throw error
  }
}

export { CLASSES, validateManualQaReceipt }
