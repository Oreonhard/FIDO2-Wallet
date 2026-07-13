import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"
import { ReviewError, sha256 } from "../final-review-contract.mjs"
import {
  CLASS_COMMANDS,
  CLASSES,
  GENERATED_BY,
  SCHEMA_VERSION,
  validateManualQaReceipt,
} from "../lib/manual-qa-manifest.mjs"

const execFileAsync = promisify(execFile)
const SPECS = [
  ["secret-scan", "SECRET_SCAN_OK", "PASS", "zero", 0],
  ["assert-no-prf-output-api", "PRF_OUTPUT_API_OK", "PASS", "zero", 0],
  ["db-only-attacker", "DB_ONLY_ATTACKER_OK", "PASS", "zero", 0],
  ["final-review-self-test", "FINAL_REVIEW_SELF_TEST_OK", "PASS", "zero", 0],
  ["injected-secret-negative", "SECRET_SCAN_REJECTED", "REJECTED", "nonzero", 1],
]

async function withRoot(action) {
  const root = await mkdtemp(path.join(tmpdir(), "manual-qa-regression-"))
  try {
    return await action(root)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

function argv(id, evidence) {
  if (id === "assert-no-prf-output-api")
    return ["node", "./scripts/qa/assert-no-prf-output-api.mjs"]
  if (id === "final-review-self-test") return ["node", "scripts/qa/final-review.mjs", "--self-test"]
  const script = id === "secret-scan" || id === "injected-secret-negative" ? "secret-scan" : id
  return [`./scripts/qa/${script}.sh`, "--evidence", evidence]
}

async function handAuthoredReceipt(root, mutate = () => {}) {
  const records = []
  for (const [id, marker, result, expectedExit, exitCode] of SPECS) {
    const evidence = path.join(root, `${id}.txt`)
    const body = `# ${id}\n${marker}\nRESULT=${result}\n`
    await writeFile(evidence, body)
    const stderr = expectedExit === "nonzero" ? `${marker}\n` : ""
    const stdout = expectedExit === "zero" ? `${marker}\n` : ""
    records.push({
      id,
      argv: argv(id, evidence),
      env: id === "injected-secret-negative" ? { ULW_INJECT_FORBIDDEN_SECRET: "1" } : {},
      expected_exit: expectedExit,
      expected_result: result,
      exit_code: exitCode,
      stdout,
      stderr,
      stdout_sha256: sha256(stdout),
      stderr_sha256: sha256(stderr),
      evidence,
      evidence_sha256: sha256(body),
      evidence_result: result,
      result,
    })
  }
  const classes = [...CLASSES].map((name) => ({ name, command_id: CLASS_COMMANDS[name] }))
  mutate(records, classes)
  const byId = new Map(records.map((record) => [record.id, record]))
  const lines = [
    "# Todo18 security QA structured receipt",
    `generated_by=${GENERATED_BY}`,
    `schema_version=${SCHEMA_VERSION}`,
    ...records.map((record) => `command=${JSON.stringify(record)}`),
    ...classes.map(({ name, command_id }) => {
      const command = byId.get(command_id)
      return `class=${JSON.stringify({
        name,
        result: "PASS",
        command_id,
        evidence_sha256: command.evidence_sha256,
      })}`
    }),
    "RESULT=PASS",
    "",
  ]
  const receipt = lines.join("\n")
  await writeFile(path.join(root, "task-18-security-qa.txt"), receipt)
  return receipt
}

test("Given schema-valid hand-authored manifest When final-review manual QA runs Then it rejects non-runner provenance", async () => {
  await withRoot(async (root) => {
    await handAuthoredReceipt(root)
    const evidence = path.join(root, "review.md")
    await assert.rejects(
      execFileAsync(process.execPath, [
        "scripts/qa/final-review.mjs",
        "--lane",
        "manual-qa",
        "--root",
        root,
        "--evidence",
        evidence,
      ]),
    )
    const review = await readFile(evidence, "utf8")
    assert.match(review, /manual_qa_receipt_not_trusted_runner_output/u)
    assert.match(review, /RESULT=REJECTED/u)
    assert.doesNotMatch(review, /APPROVED/u)
  })
})

test("Given cross-command adversarial class rebinding When validating receipt Then it rejects", async () => {
  await withRoot(async (root) => {
    const receipt = await handAuthoredReceipt(root, (_records, classes) => {
      classes.find((record) => record.name === "malformed_input").command_id = "db-only-attacker"
    })
    await assert.rejects(
      () => validateManualQaReceipt(receipt, root),
      (error) =>
        error instanceof ReviewError && error.message === "manual_qa_adversarial_class_unconfirmed",
    )
  })
})

test("Given actual receipt runner output When final-review manual QA runs Then it approves fresh runner evidence", async () => {
  await withRoot(async (root) => {
    const receipt = path.join(root, "task-18-security-qa.txt")
    await execFileAsync(process.execPath, [
      "scripts/qa/manual-qa-receipt.mjs",
      "--root",
      root,
      "--evidence",
      receipt,
    ])
    const review = path.join(root, "review.md")
    const result = await execFileAsync(process.execPath, [
      "scripts/qa/final-review.mjs",
      "--lane",
      "manual-qa",
      "--root",
      root,
      "--evidence",
      review,
    ])
    const text = await readFile(review, "utf8")
    assert.match(result.stdout, /APPROVED lane=manual-qa/u)
    assert.match(text, /trusted_manual_qa_runner=pass/u)
    assert.match(text, /RESULT=PASS/u)
  })
})
