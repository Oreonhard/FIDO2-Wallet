import assert from "node:assert/strict"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { test } from "node:test"
import { ReviewError, readContract, sha256 } from "../final-review-contract.mjs"
import {
  CLASS_COMMANDS,
  CLASSES,
  GENERATED_BY,
  SCHEMA_VERSION,
  validateManualQaReceipt,
} from "../lib/manual-qa-manifest.mjs"

const c = (id, argv, marker, result = "PASS", exit = 0) => ({ id, argv, marker, result, exit })
// biome-ignore format: compact fixture table keeps this focused test file under the LOC ceiling.
const COMMANDS = [
  c("secret-scan", ["./scripts/qa/secret-scan.sh", "--evidence"], "SECRET_SCAN_OK"),
  c("assert-no-prf-output-api", ["node", "./scripts/qa/assert-no-prf-output-api.mjs"], "PRF_OUTPUT_API_OK"),
  c("db-only-attacker", ["./scripts/qa/db-only-attacker.sh", "--evidence"], "DB_ONLY_ATTACKER_OK"),
  c("final-review-self-test", ["node", "scripts/qa/final-review.mjs", "--self-test"], "FINAL_REVIEW_SELF_TEST_OK"),
  c("injected-secret-negative", ["./scripts/qa/secret-scan.sh", "--evidence"], "SECRET_SCAN_REJECTED", "REJECTED", 1),
]

async function withRoot(action) {
  const root = await mkdtemp(path.join(tmpdir(), "final-review-contract-"))
  try {
    return await action(root)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

async function writeEvidence(root, id, marker, result) {
  const file = path.join(root, `${id}.txt`)
  const body = `# ${id}\nmarker=${marker}\nunique=${id}\nRESULT=${result}\n`
  await writeFile(file, body)
  return { file, digest: sha256(body) }
}

async function validRecords(root) {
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

function receipt(records, classes = [...CLASSES], fields = {}) {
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

async function rejectReason(root, mutate, reason) {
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

test("Given result-control lines When readContract parses them Then only exact PASS or REJECTED is accepted", async () => {
  const cases = [
    ["exact pass", "RESULT=PASS\n", true],
    ["trailing space", "RESULT=PASS \n", false],
    ["spaced assignment", "RESULT =PASS\n", false],
    ["commented value", "RESULT=PASS #x\n", false],
    ["duplicate", "RESULT=PASS\nRESULT=REJECTED\n", false],
    ["unknown", "RESULT=RUNNING\n", false],
  ]
  await withRoot(async (root) => {
    for (const [name, body, accepted] of cases) {
      const file = path.join(root, `${name.replaceAll(" ", "-")}.txt`)
      await writeFile(file, body)
      if (accepted) assert.equal((await readContract(file)).result, "PASS")
      else await assert.rejects(readContract(file), ReviewError)
    }
  })
})

test("Given runner schema command records When validating manual QA Then the receipt is accepted", async () => {
  await withRoot(async (root) => validateManualQaReceipt(receipt(await validRecords(root)), root))
})

test("Given strong fabricated prose with valid digests When validating manual QA Then it rejects with exact reason", async () => {
  await withRoot(async (root) => {
    const happy = await writeEvidence(
      root,
      "fabricated-happy",
      "SECRET_SCAN_OK PRF_OUTPUT_API_OK DB_ONLY_ATTACKER_OK FINAL_REVIEW_SELF_TEST_OK",
      "PASS",
    )
    const negative = await writeEvidence(
      root,
      "fabricated-negative",
      "SECRET_SCAN_REJECTED redacted",
      "REJECTED",
    )
    await assert.rejects(
      () =>
        validateManualQaReceipt(
          [
            "Happy command:",
            `artifact=${happy.file}`,
            `artifact_sha256=${happy.digest}`,
            "Injected forbidden secret negative command:",
            `artifact=${negative.file}`,
            `artifact_sha256=${negative.digest}`,
            "Adversarial classes:",
            [...CLASSES].map((name) => `- ${name}: result=PASS`).join("\n"),
            "RESULT=PASS",
            "",
          ].join("\n"),
          root,
        ),
      (error) => {
        assert.equal(
          error instanceof ReviewError && error.message,
          "manual_qa_generated_by_missing",
        )
        return true
      },
    )
  })
})

test("Given missing or unknown manifest headers When validating manual QA Then exact reasons are returned", async () => {
  await withRoot(async (root) => {
    for (const [reason, fields] of [
      ["manual_qa_generated_by_missing", { generatedBy: null }],
      ["manual_qa_schema_missing", { schema: null }],
      ["manual_qa_schema_unknown", { schema: "future" }],
    ]) {
      await rejectReason(root, (records) => receipt(records, [...CLASSES], fields), reason)
    }
  })
})

test("Given command record mutations When validating manual QA Then exact reasons are returned", async () => {
  await withRoot(async (root) => {
    const change = (fn) => (records) => {
      fn(records)
      return receipt(records)
    }
    const cases = [
      ["manual_qa_command_record_missing", (records) => receipt(records.slice(1))],
      [
        "manual_qa_artifact_digest_mismatch",
        change((records) => {
          records[0].evidence_sha256 = "0".repeat(64)
        }),
      ],
      [
        "manual_qa_command_wrong_exit",
        change((records) => {
          records[0].exit_code = 1
        }),
      ],
      [
        "manual_qa_command_wrong_result",
        change((records) => {
          records[0].result = "REJECTED"
        }),
      ],
      [
        "manual_qa_command_marker_missing",
        change((records) => {
          records[0].stdout = ""
          records[0].stdout_sha256 = sha256("")
        }),
      ],
      [
        "manual_qa_command_unexpected",
        change((records) => {
          records[0].id = "unexpected"
        }),
      ],
    ]
    for (const [reason, mutate] of cases) await rejectReason(root, mutate, reason)
  })
})

test("Given reused artifacts or digests When validating manual QA Then exact reasons are returned", async () => {
  await withRoot(async (root) => {
    await rejectReason(
      root,
      (records) => {
        records[1].evidence = records[0].evidence
        records[1].evidence_sha256 = records[0].evidence_sha256
        return receipt(records)
      },
      "manual_qa_artifact_not_distinct",
    )
    await rejectReason(
      root,
      async (records) => {
        const body = "# shared\nSECRET_SCAN_OK\nPRF_OUTPUT_API_OK\nRESULT=PASS\n"
        await writeFile(records[0].evidence, body)
        await writeFile(records[1].evidence, body)
        records[0].evidence_sha256 = sha256(body)
        records[1].evidence_sha256 = sha256(body)
        return receipt(records)
      },
      "manual_qa_artifact_digest_reused",
    )
  })
})

test("Given class mutations When validating manual QA Then exact reasons are returned", async () => {
  await withRoot(async (root) => {
    for (const [reason, classes] of [
      ["manual_qa_adversarial_class_duplicate", ["malformed_input", ...CLASSES]],
      ["manual_qa_adversarial_classes_missing", [...CLASSES].slice(1)],
      [
        "manual_qa_adversarial_class_unexpected",
        [...[...CLASSES].slice(0, -1), "unexpected_class"],
      ],
    ]) {
      await rejectReason(root, (records) => receipt(records, classes), reason)
    }
  })
})
