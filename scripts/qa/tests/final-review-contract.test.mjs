import assert from "node:assert/strict"
import { access, writeFile } from "node:fs/promises"
import path from "node:path"
import { test } from "node:test"
import { ReviewError, readContract, sha256 } from "../final-review-contract.mjs"
import {
  CLASSES,
  receipt,
  rejectReason,
  runFinalReview,
  validateManualQaReceipt,
  validRecords,
  withRoot,
  writeEvidence,
} from "./helpers/final-review-contract-fixtures.mjs"

async function missing(file) {
  try {
    await access(file)
    return false
  } catch {
    return true
  }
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

test("Given all lane with invalid manual QA When final review runs Then it rejects before code-security artifacts", async () => {
  await withRoot(async (root) => {
    const evidence = path.join(root, "review.md")
    await writeFile(path.join(root, "task-17-platform-smoke.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-18-security-qa.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-19-live-api.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-20-docs.txt"), "RESULT=PASS\n")

    const result = await runFinalReview(["--lane", "all", "--root", root, "--evidence", evidence])
    const contract = await readContract(evidence)

    assert.equal(result.exitCode, 1, result.output)
    assert.equal(contract.result, "REJECTED")
    assert.match(
      await import("node:fs/promises").then(({ readFile }) => readFile(evidence, "utf8")),
      /manual_qa_generated_by_missing/u,
    )
    assert.equal(await missing(path.join(root, "final-review-all-secret-scan.txt")), true)
    assert.equal(await missing(path.join(root, "final-review-all-db-only-attacker.txt")), true)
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
