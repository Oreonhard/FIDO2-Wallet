import { spawnSync } from "node:child_process"
import { mkdir, writeFile } from "node:fs/promises"
import path from "node:path"
import process from "node:process"
import { readContract, sha256 } from "./final-review-contract.mjs"
import { CLASS_COMMANDS, CLASSES, GENERATED_BY, SCHEMA_VERSION } from "./lib/manual-qa-manifest.mjs"

const DEFAULT_ROOT = ".omo/evidence/fido2-prf-cloud-wallet"
const COMMANDS = [
  {
    id: "secret-scan",
    argv: ["./scripts/qa/secret-scan.sh", "--evidence"],
    evidenceName: "task-18-secret-scan.txt",
    marker: "SECRET_SCAN_OK",
    expectedResult: "PASS",
    expectedExit: "zero",
  },
  {
    id: "assert-no-prf-output-api",
    argv: ["node", "./scripts/qa/assert-no-prf-output-api.mjs"],
    evidenceName: "task-18-assert-no-prf-output-api.txt",
    marker: "PRF_OUTPUT_API_OK",
    expectedResult: "PASS",
    expectedExit: "zero",
    transcript: true,
  },
  {
    id: "db-only-attacker",
    argv: ["./scripts/qa/db-only-attacker.sh", "--evidence"],
    evidenceName: "task-18-db-only-attacker.txt",
    marker: "DB_ONLY_ATTACKER_OK",
    expectedResult: "PASS",
    expectedExit: "zero",
  },
  {
    id: "final-review-self-test",
    argv: ["node", "scripts/qa/final-review.mjs", "--self-test"],
    evidenceName: "task-18-final-review-self-test.txt",
    marker: "FINAL_REVIEW_SELF_TEST_OK",
    expectedResult: "PASS",
    expectedExit: "zero",
    transcript: true,
  },
  {
    id: "injected-secret-negative",
    argv: ["./scripts/qa/secret-scan.sh", "--evidence"],
    evidenceName: "task-18-secret-scan-negative.txt",
    marker: "SECRET_SCAN_REJECTED",
    expectedResult: "REJECTED",
    expectedExit: "nonzero",
    env: { ULW_INJECT_FORBIDDEN_SECRET: "1" },
  },
]
function parseArgs(argv) {
  const options = { root: DEFAULT_ROOT }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    if (arg === "--root") options.root = argv[++index]
    else if (arg === "--evidence") options.evidence = argv[++index]
    else if (arg === "--help") {
      process.stdout.write(
        "Usage: node scripts/qa/manual-qa-receipt.mjs [--root PATH] [--evidence PATH]\n",
      )
      process.exit(0)
    } else throw new Error(`unsupported_argument ${arg}`)
  }
  options.evidence ??= path.join(options.root, "task-18-security-qa.txt")
  return options
}

function expectedExitMatched(status, expected) {
  return expected === "zero" ? status === 0 : status > 0
}

async function writeTranscript(file, command, result) {
  const pass = expectedExitMatched(result.status, command.expectedExit)
  const lines = [
    `# Todo18 ${command.id} transcript`,
    `command_id=${command.id}`,
    `exit_code=${result.status}`,
    `stdout_sha256=${sha256(result.stdout)}`,
    `stderr_sha256=${sha256(result.stderr)}`,
    `stdout_marker=${result.stdout.includes(command.marker) ? command.marker : "missing"}`,
    `stderr_marker=${result.stderr.includes(command.marker) ? command.marker : "missing"}`,
    pass ? `RESULT=${command.expectedResult}` : "RESULT=REJECTED",
  ]
  await writeFile(file, `${lines.join("\n")}\n`)
}

async function runCommand(command, root) {
  const evidence = path.join(root, command.evidenceName)
  const argv = command.argv.at(-1) === "--evidence" ? [...command.argv, evidence] : command.argv
  const [binary, ...args] = argv
  const child = spawnSync(binary, args, {
    encoding: "utf8",
    env: { ...process.env, ...(command.env ?? {}) },
    timeout: 30_000,
  })
  const result = {
    status: child.status ?? 124,
    stdout: child.stdout ?? "",
    stderr: child.stderr ?? "",
  }
  if (command.transcript) await writeTranscript(evidence, command, result)
  const contract = await readContract(evidence)
  return {
    id: command.id,
    argv,
    env: command.env ?? {},
    expected_exit: command.expectedExit,
    expected_result: command.expectedResult,
    exit_code: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
    stdout_sha256: sha256(result.stdout),
    stderr_sha256: sha256(result.stderr),
    evidence,
    evidence_sha256: contract.textHash,
    evidence_result: contract.result,
    result: contract.result,
  }
}

function commandPassed(record) {
  return (
    expectedExitMatched(record.exit_code, record.expected_exit) &&
    record.result === record.expected_result &&
    `${record.stdout}\n${record.stderr}`.includes(
      COMMANDS.find((command) => command.id === record.id).marker,
    )
  )
}

async function writeReceipt(file, root, records, result) {
  const byId = new Map(records.map((record) => [record.id, record]))
  const createdAt = new Date().toISOString()
  const lines = [
    "# Todo18 security QA structured receipt",
    `generated_by=${GENERATED_BY}`,
    `schema_version=${SCHEMA_VERSION}`,
    `created_at=${createdAt}`,
    `run_id=${sha256(`${createdAt}:${path.resolve(root)}`).slice(0, 16)}`,
    ...records.map((record) => `command=${JSON.stringify(record)}`),
  ]
  for (const name of CLASSES) {
    const command = byId.get(CLASS_COMMANDS[name])
    lines.push(
      `class=${JSON.stringify({
        name,
        result: "PASS",
        command_id: command.id,
        evidence_sha256: command.evidence_sha256,
      })}`,
    )
  }
  lines.push(`RESULT=${result}`)
  await writeFile(file, `${lines.join("\n")}\n`)
}

const options = parseArgs(process.argv.slice(2))
await mkdir(options.root, { recursive: true })
const records = []
for (const command of COMMANDS) records.push(await runCommand(command, options.root))
const result = records.every(commandPassed) ? "PASS" : "REJECTED"
await writeReceipt(options.evidence, options.root, records, result)
if (result === "PASS") {
  process.stdout.write(`TODO18_MANUAL_QA_RECEIPT_OK evidence=${options.evidence}\n`)
} else {
  process.stderr.write(`TODO18_MANUAL_QA_RECEIPT_REJECTED evidence=${options.evidence}\n`)
  process.exitCode = 1
}
