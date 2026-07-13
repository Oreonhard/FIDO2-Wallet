import { readFile } from "node:fs/promises"
import path from "node:path"
import { ReviewError, readContract, sha256 } from "../final-review-contract.mjs"

const SCHEMA_VERSION = "todo18.manual-qa.v1"
const GENERATED_BY = "todo18-manual-qa-runner"
const RAW_SENTINEL = ["ULW", "FORBIDDEN", "PRF", "OUTPUT", "SENTINEL"].join("_")
const COMMANDS = new Map([
  [
    "secret-scan",
    {
      argv: ["./scripts/qa/secret-scan.sh", "--evidence"],
      marker: "SECRET_SCAN_OK",
      result: "PASS",
      exit: "zero",
    },
  ],
  [
    "assert-no-prf-output-api",
    {
      argv: ["node", "./scripts/qa/assert-no-prf-output-api.mjs"],
      marker: "PRF_OUTPUT_API_OK",
      result: "PASS",
      exit: "zero",
    },
  ],
  [
    "db-only-attacker",
    {
      argv: ["./scripts/qa/db-only-attacker.sh", "--evidence"],
      marker: "DB_ONLY_ATTACKER_OK",
      result: "PASS",
      exit: "zero",
    },
  ],
  [
    "final-review-self-test",
    {
      argv: ["node", "scripts/qa/final-review.mjs", "--self-test"],
      marker: "FINAL_REVIEW_SELF_TEST_OK",
      result: "PASS",
      exit: "zero",
    },
  ],
  [
    "injected-secret-negative",
    {
      argv: ["./scripts/qa/secret-scan.sh", "--evidence"],
      env: { ULW_INJECT_FORBIDDEN_SECRET: "1" },
      marker: "SECRET_SCAN_REJECTED",
      result: "REJECTED",
      exit: "nonzero",
    },
  ],
])
const CLASSES = new Set([
  "malformed_input",
  "stale_state",
  "dirty_worktree",
  "hung_commands",
  "flaky_tests",
  "misleading_success_output",
  "generated_or_cached_artifacts",
  "repeated_interruptions/cancel_resume",
  "prompt_injection/untrusted_external_text",
])
const CLASS_COMMANDS = {
  malformed_input: "final-review-self-test",
  stale_state: "final-review-self-test",
  dirty_worktree: "secret-scan",
  hung_commands: "final-review-self-test",
  flaky_tests: "final-review-self-test",
  misleading_success_output: "final-review-self-test",
  generated_or_cached_artifacts: "secret-scan",
  "repeated_interruptions/cancel_resume": "final-review-self-test",
  "prompt_injection/untrusted_external_text": "injected-secret-negative",
}

function jsonLines(text, prefix, reason) {
  return text
    .split(/\r?\n/u)
    .filter((line) => line.startsWith(prefix))
    .map((line) => {
      try {
        return JSON.parse(line.slice(prefix.length))
      } catch {
        throw new ReviewError(reason, [line.slice(0, 80)])
      }
    })
}

function scalar(text, key, reason) {
  const matches = text.match(new RegExp(`^${key}=(.+)$`, "gmu")) ?? []
  if (matches.length !== 1) throw new ReviewError(reason, [key])
  return matches[0].slice(key.length + 1)
}

function assertContractText(text) {
  const resultLines = text.split(/\r?\n/u).filter((line) => /^\s*RESULT\b/u.test(line))
  if (resultLines.length !== 1 || resultLines[0] !== "RESULT=PASS") {
    throw new ReviewError("malformed_evidence_contract", ["manual-qa-receipt"])
  }
}

function scopedPath(root, file) {
  if (typeof file !== "string" || file.length === 0) {
    throw new ReviewError("manual_qa_artifact_missing")
  }
  const resolved = path.resolve(file)
  const rootPath = path.resolve(root)
  if (resolved !== rootPath && !resolved.startsWith(`${rootPath}${path.sep}`)) {
    throw new ReviewError("manual_qa_artifact_out_of_scope", [file])
  }
  return resolved
}

function assertArgv(record, expected) {
  if (!Array.isArray(record.argv))
    throw new ReviewError("manual_qa_command_unexpected", [record.id])
  const expectedArgs =
    expected.argv.length === 2 && expected.argv[1] === "--evidence"
      ? [...expected.argv, record.evidence]
      : expected.argv
  if (JSON.stringify(record.argv) !== JSON.stringify(expectedArgs)) {
    throw new ReviewError("manual_qa_command_unexpected", [record.id])
  }
}

function assertEnv(record, expected) {
  const actual = record.env ?? {}
  if (JSON.stringify(actual) !== JSON.stringify(expected.env ?? {})) {
    throw new ReviewError("manual_qa_command_unexpected", [record.id])
  }
}

function assertOutcome(record, expected, contract) {
  const exitOk = expected.exit === "zero" ? record.exit_code === 0 : record.exit_code > 0
  if (!exitOk) throw new ReviewError("manual_qa_command_wrong_exit", [record.id])
  if (
    record.expected_exit !== expected.exit ||
    record.expected_result !== expected.result ||
    record.result !== expected.result ||
    record.evidence_result !== expected.result ||
    contract.result !== expected.result
  ) {
    throw new ReviewError("manual_qa_command_wrong_result", [record.id])
  }
}

async function validateCommand(record, root) {
  if (typeof record.id !== "string" || !COMMANDS.has(record.id)) {
    throw new ReviewError("manual_qa_command_unexpected", [record.id ?? "missing"])
  }
  const expected = COMMANDS.get(record.id)
  assertArgv(record, expected)
  assertEnv(record, expected)
  const evidencePath = scopedPath(root, record.evidence)
  const evidenceText = await readFile(evidencePath, "utf8")
  const contract = await readContract(evidencePath)
  if (record.evidence_sha256 !== contract.textHash) {
    throw new ReviewError("manual_qa_artifact_digest_mismatch", [record.id, record.evidence])
  }
  if (record.stdout_sha256 !== sha256(record.stdout ?? "")) {
    throw new ReviewError("manual_qa_stdout_digest_mismatch", [record.id])
  }
  if (record.stderr_sha256 !== sha256(record.stderr ?? "")) {
    throw new ReviewError("manual_qa_stderr_digest_mismatch", [record.id])
  }
  assertOutcome(record, expected, contract)
  const observable = `${record.stdout ?? ""}\n${record.stderr ?? ""}`
  if (!observable.includes(expected.marker)) {
    throw new ReviewError("manual_qa_command_marker_missing", [record.id])
  }
  if (record.id === "injected-secret-negative") {
    if (observable.includes(RAW_SENTINEL) || evidenceText.includes("APPROVED")) {
      throw new ReviewError("manual_qa_negative_leaked_or_approved", [record.id])
    }
  }
  return { ...record, resolvedEvidence: evidencePath }
}

function validateCommandSet(records) {
  if (records.length !== COMMANDS.size) throw new ReviewError("manual_qa_command_record_missing")
  const byId = new Map()
  for (const record of records) {
    if (!COMMANDS.has(record.id)) throw new ReviewError("manual_qa_command_unexpected", [record.id])
    if (byId.has(record.id)) throw new ReviewError("manual_qa_command_duplicate", [record.id])
    byId.set(record.id, record)
  }
  for (const id of COMMANDS.keys()) {
    if (!byId.has(id)) throw new ReviewError("manual_qa_command_record_missing", [id])
  }
}

function validateClasses(records, commandsById) {
  const seen = new Set()
  for (const record of records) {
    if (!CLASSES.has(record.name)) {
      throw new ReviewError("manual_qa_adversarial_class_unexpected", [record.name])
    }
    if (seen.has(record.name))
      throw new ReviewError("manual_qa_adversarial_class_duplicate", [record.name])
    if (record.result !== "PASS" || !commandsById.has(record.command_id)) {
      throw new ReviewError("manual_qa_adversarial_class_unconfirmed", [record.name])
    }
    if (record.command_id !== CLASS_COMMANDS[record.name]) {
      throw new ReviewError("manual_qa_adversarial_class_unconfirmed", [record.name])
    }
    const command = commandsById.get(record.command_id)
    if (record.evidence_sha256 !== command.evidence_sha256) {
      throw new ReviewError("manual_qa_adversarial_class_unconfirmed", [record.name])
    }
    seen.add(record.name)
  }
  if (seen.size !== CLASSES.size) throw new ReviewError("manual_qa_adversarial_classes_missing")
}

export async function validateManualQaReceipt(text, root) {
  assertContractText(text)
  if (scalar(text, "generated_by", "manual_qa_generated_by_missing") !== GENERATED_BY) {
    throw new ReviewError("manual_qa_generated_by_missing")
  }
  if (scalar(text, "schema_version", "manual_qa_schema_missing") !== SCHEMA_VERSION) {
    throw new ReviewError("manual_qa_schema_unknown")
  }
  const commands = jsonLines(text, "command=", "manual_qa_command_record_malformed")
  validateCommandSet(commands)
  const validated = await Promise.all(commands.map((record) => validateCommand(record, root)))
  const paths = validated.map((record) => record.resolvedEvidence)
  if (new Set(paths).size !== paths.length) throw new ReviewError("manual_qa_artifact_not_distinct")
  const digests = validated.map((record) => record.evidence_sha256)
  if (new Set(digests).size !== digests.length)
    throw new ReviewError("manual_qa_artifact_digest_reused")
  const byId = new Map(validated.map((record) => [record.id, record]))
  validateClasses(jsonLines(text, "class=", "manual_qa_adversarial_class_malformed"), byId)
}

export { CLASS_COMMANDS, CLASSES, COMMANDS, GENERATED_BY, SCHEMA_VERSION }
