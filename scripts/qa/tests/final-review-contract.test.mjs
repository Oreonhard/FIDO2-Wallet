import assert from "node:assert/strict"
import { access, rm, writeFile } from "node:fs/promises"
import path from "node:path"
import { test } from "node:test"
import { ReviewError, readContract, sha256 } from "../final-review-contract.mjs"
import { currentGitMetadata } from "../lib/final-review-provenance.mjs"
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
import "./final-review-canonical-provenance.test.mjs"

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

test("Given manual-QA lane with invalid receipt When final review runs Then it rejects before code-security artifacts", async () => {
  await withRoot(async (root) => {
    const evidence = path.join(root, "review.md")
    await writeFile(path.join(root, "task-17-platform-smoke.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-18-security-qa.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-19-live-api.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-20-docs.txt"), "RESULT=PASS\n")

    const result = await runFinalReview([
      "--lane",
      "manual-qa",
      "--root",
      root,
      "--evidence",
      evidence,
    ])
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

test("Given fabricated one-line task evidence When final-review all runs Then plan compliance rejects provenance", async () => {
  await withRoot(async (root) => {
    const evidence = path.join(root, "review.md")
    await writeFile(path.join(root, "task-17-platform-smoke.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-18-security-qa.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-19-live-api.txt"), "RESULT=PASS\n")
    await writeFile(path.join(root, "task-20-docs.txt"), "RESULT=PASS\n")

    const result = await runFinalReview(["--lane", "all", "--root", root, "--evidence", evidence])
    const review = await import("node:fs/promises").then(({ readFile }) =>
      readFile(evidence, "utf8"),
    )

    assert.equal(result.exitCode, 1, result.output)
    assert.match(review, /task_evidence_noncanonical/u)
    assert.match(review, /RESULT=REJECTED/u)
    assert.doesNotMatch(review, /APPROVED/u)
    assert.equal(await missing(path.join(root, "final-review-all-secret-scan.txt")), true)
  })
})

test("Given marker-complete fabricated Task17 Task19 and Task20 evidence When plan compliance runs Then it rejects provenance", async () => {
  await withRoot(async (root) => {
    const evidence = path.join(root, "review.md")
    await writeFile(
      path.join(root, "task-17-platform-smoke.txt"),
      [
        "task=17",
        "- scenario=literal production domain binding assertion",
        "task-17-ios-fake.txt",
        "task-17-android-fake.txt",
        "DEVICE_UNAVAILABLE",
        "artifact=.omo/evidence/fake-task17.txt",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-18-security-qa.txt"),
      [
        "generated_by=todo18-manual-qa-runner",
        "schema_version=todo18.manual-qa.v1",
        "command={}",
        "class={}",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-19-live-api.txt"),
      [
        "transport_observable=curl_i_http_status_header_body_transcript",
        "database_migrations=latest attempts=1",
        "ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=w1",
        "ASSERT_OK db_key_wrapping_material_stored wallet_id=w1",
        "db_state wallet_id=w1 encrypted_blob=stored key_wrappings=1",
        "HTTP_TOTAL=22 HTTP_200=20",
        "ASSERTIONS_TOTAL=40",
        "APPROVED case=full-happy",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-20-docs.txt"),
      [
        "task=20",
        "scenario=docs happy claim check",
        "invocation=pnpm docs:check",
        "DOC_CLAIMS_OK",
        "artifact=.omo/evidence/fake-task20.txt",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )

    const result = await runFinalReview([
      "--lane",
      "plan-compliance",
      "--root",
      root,
      "--evidence",
      evidence,
    ])
    const review = await import("node:fs/promises").then(({ readFile }) =>
      readFile(evidence, "utf8"),
    )

    assert.equal(result.exitCode, 1, result.output)
    assert.match(review, /task_evidence_noncanonical/u)
    assert.match(review, /RESULT=REJECTED/u)
    assert.doesNotMatch(review, /APPROVED/u)
  })
})

test("Given marker-shaped task evidence with dummy non-empty artifacts When plan compliance runs Then it rejects noncanonical provenance", async () => {
  await withRoot(async (root) => {
    const evidence = path.join(root, "review.md")
    const artifacts = [
      "task-17-assert-domain-binding-prod.txt",
      "task-17-ios-fake.txt",
      "task-17-android-fake.txt",
      "task-17-ios-real.txt",
      "task-17-android-real.txt",
      "phase-06-f1-task20-docs-check.log",
      "phase-06-f1-task20-direct-doc-claims.log",
      "phase-06-f1-task20-doc-claims-test.log",
    ].map((name) => path.join(root, name))
    await Promise.all(artifacts.map((artifact) => writeFile(artifact, "non-empty dummy\n")))

    await writeFile(
      path.join(root, "task-17-platform-smoke.txt"),
      [
        "task=17",
        "- scenario=literal production domain binding assertion",
        "  invocation=./scripts/qa/assert-domain-binding.mjs --prod",
        "  observable=DOMAIN_BINDING_APPROVED; exit_code=0",
        `  artifact=${artifacts[0]}`,
        "- scenario=literal iOS fake PRF smoke",
        `  artifact=${artifacts[1]}`,
        "- scenario=literal Android fake PRF smoke",
        `  artifact=${artifacts[2]}`,
        "- scenario=literal iOS real PRF smoke without env/device",
        `  artifact=${artifacts[3]}`,
        "- scenario=literal Android real PRF smoke without env/device",
        `  artifact=${artifacts[4]}`,
        "DEVICE_UNAVAILABLE",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-18-security-qa.txt"),
      [
        "generated_by=todo18-manual-qa-runner",
        "schema_version=todo18.manual-qa.v1",
        "command={}",
        "class={}",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-19-live-api.txt"),
      [
        "transport_observable=curl_i_http_status_header_body_transcript",
        "case=full-happy",
        `command=./scripts/qa/live-wallet-api.sh --case full-happy --port 43191 --evidence ${path.join(root, "task-19-live-api.txt")}`,
        "database_migrations=latest attempts=1",
        "ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=w1",
        "ASSERT_OK db_key_wrapping_material_stored wallet_id=w1",
        "ASSERT_OK live_db_only_projection_stored wallet_id=w1",
        "DB_MATERIAL wallet_key_wrappings.fake.wrapped_dek decoded_length=48 sha256=aaaaaaaa",
        "DB_MATERIAL wallets.encrypted_blob decoded_length=96 sha256=bbbbbbbb",
        "LIVE_DB_ONLY_PROJECTION<<JSON",
        '{"schema_version":"todo18.live-db-projection.v1","projection_source":"live_db_material"}',
        "JSON",
        "db_state wallet_id=w1 encrypted_blob=stored key_wrappings=1",
        "HTTP_TOTAL=1 HTTP_200=1",
        "ASSERTIONS_TOTAL=1",
        "APPROVED case=full-happy",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-20-docs.txt"),
      [
        "task=20",
        "scenario=docs happy claim check",
        "invocation=pnpm docs:check",
        "DOC_CLAIMS_OK",
        `artifact=${artifacts[5]}`,
        "scenario=direct claim checker",
        "invocation=node scripts/qa/assert-doc-claims.mjs",
        `artifact=${artifacts[6]}`,
        "scenario=doc claim regression tests",
        "invocation=node --test scripts/qa/tests/doc-claims.test.mjs",
        `artifact=${artifacts[7]}`,
        "RESULT=PASS",
        "",
      ].join("\n"),
    )

    const result = await runFinalReview([
      "--lane",
      "plan-compliance",
      "--root",
      root,
      "--evidence",
      evidence,
    ])
    const review = await import("node:fs/promises").then(({ readFile }) =>
      readFile(evidence, "utf8"),
    )

    assert.equal(result.exitCode, 1, result.output)
    assert.match(review, /task_evidence_noncanonical/u)
    assert.match(review, /RESULT=REJECTED/u)
    assert.doesNotMatch(review, /APPROVED/u)
  })
})

test("Given marker-shaped Task17 Task19 and Task20 aggregate evidence in a temp root When plan compliance runs Then provenance rejects it", async () => {
  await withRoot(async (root) => {
    const evidence = path.join(root, "review.md")
    const task17Domain = path.join(root, "task-17-assert-domain-binding-prod.txt")
    const task17IosFake = path.join(root, "task-17-ios-fake.txt")
    const task17AndroidFake = path.join(root, "task-17-android-fake.txt")
    const task17IosReal = path.join(root, "task-17-ios-real.txt")
    const task17AndroidReal = path.join(root, "task-17-android-real.txt")
    const task20Docs = path.join(root, "phase-06-f1-task20-docs-check.log")
    const task20Direct = path.join(root, "phase-06-f1-task20-direct-doc-claims.log")
    const task20Tests = path.join(root, "phase-06-f1-task20-doc-claims-test.log")
    await Promise.all(
      [
        [task17Domain, "DOMAIN_BINDING_APPROVED mode=prod\n"],
        [task17IosFake, "platform=ios\nmode=fake\nRESULT=APPROVED\n"],
        [task17AndroidFake, "platform=android\nmode=fake\nRESULT=APPROVED\n"],
        [
          task17IosReal,
          "platform=ios\nmode=real\nDEVICE_UNAVAILABLE reason=missing_required_env\nRESULT=DEVICE_UNAVAILABLE\n",
        ],
        [
          task17AndroidReal,
          "platform=android\nmode=real\nDEVICE_UNAVAILABLE reason=missing_required_env\nRESULT=DEVICE_UNAVAILABLE\n",
        ],
        [task20Docs, "DOC_CLAIMS_OK root=/tmp files=7\n"],
        [task20Direct, "DOC_CLAIMS_OK root=/tmp files=7\n"],
        [task20Tests, "tests 15\npass 15\nfail 0\n"],
      ].map(([file, body]) => writeFile(file, body)),
    )
    await writeFile(
      path.join(root, "task-17-platform-smoke.txt"),
      [
        "# Todo17 platform domain binding and PRF smoke gate",
        "task=17",
        "- scenario=literal production domain binding assertion",
        "  invocation=./scripts/qa/assert-domain-binding.mjs --prod",
        "  observable=DOMAIN_BINDING_APPROVED; exit_code=0",
        `  artifact=${task17Domain}`,
        "- scenario=literal iOS fake PRF smoke",
        `  artifact=${task17IosFake}`,
        "- scenario=literal Android fake PRF smoke",
        `  artifact=${task17AndroidFake}`,
        "- scenario=literal iOS real PRF smoke without env/device",
        `  artifact=${task17IosReal}`,
        "- scenario=literal Android real PRF smoke without env/device",
        `  artifact=${task17AndroidReal}`,
        "observable=DEVICE_UNAVAILABLE",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-18-security-qa.txt"),
      [
        "generated_by=todo18-manual-qa-runner",
        "schema_version=todo18.manual-qa.v1",
        "command={}",
        "class={}",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-19-live-api.txt"),
      [
        "transport_observable=curl_i_http_status_header_body_transcript",
        "case=full-happy",
        `command=./scripts/qa/live-wallet-api.sh --case full-happy --port 43191 --evidence ${path.join(root, "task-19-live-api.txt")}`,
        "database_migrations=latest attempts=1",
        "ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=w1",
        "ASSERT_OK db_key_wrapping_material_stored wallet_id=w1",
        "ASSERT_OK live_db_only_projection_stored wallet_id=w1",
        "DB_MATERIAL wallet_key_wrappings.fake.wrapped_dek decoded_length=48 sha256=aaaaaaaa",
        "DB_MATERIAL wallets.encrypted_blob decoded_length=96 sha256=bbbbbbbb",
        "LIVE_DB_ONLY_PROJECTION<<JSON",
        '{"schema_version":"todo18.live-db-projection.v1","projection_source":"live_db_material"}',
        "JSON",
        "db_state wallet_id=w1 encrypted_blob=stored key_wrappings=1",
        "HTTP_TOTAL=1 HTTP_200=1",
        "ASSERTIONS_TOTAL=1",
        "APPROVED case=full-happy",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )
    await writeFile(
      path.join(root, "task-20-docs.txt"),
      [
        "task=20",
        "scenario=docs happy claim check",
        "invocation=pnpm docs:check",
        "DOC_CLAIMS_OK",
        `artifact=${task20Docs}`,
        "scenario=direct claim checker",
        "invocation=node scripts/qa/assert-doc-claims.mjs",
        `artifact=${task20Direct}`,
        "scenario=doc claim regression tests",
        "invocation=node --test scripts/qa/tests/doc-claims.test.mjs",
        `artifact=${task20Tests}`,
        "RESULT=PASS",
        "",
      ].join("\n"),
    )

    const result = await runFinalReview([
      "--lane",
      "plan-compliance",
      "--root",
      root,
      "--evidence",
      evidence,
    ])
    const review = await import("node:fs/promises").then(({ readFile }) =>
      readFile(evidence, "utf8"),
    )

    assert.equal(result.exitCode, 1, result.output)
    assert.match(review, /task_evidence_noncanonical/u)
    assert.match(review, /RESULT=REJECTED/u)
    assert.doesNotMatch(review, /APPROVED/u)
  })
})


test("Given untracked file content changes When git metadata is recorded Then untracked content hash changes", async () => {
  const file = path.join(
    process.cwd(),
    `.tmp-final-review-untracked-${process.pid}-${Date.now()}.txt`,
  )
  try {
    await writeFile(file, "alpha\n")
    const first = currentGitMetadata()
    await writeFile(file, "beta\n")
    const second = currentGitMetadata()

    assert.match(first.untrackedContentSha256, /^[a-f0-9]{64}$/u)
    assert.match(second.untrackedContentSha256, /^[a-f0-9]{64}$/u)
    assert.notEqual(first.untrackedContentSha256, second.untrackedContentSha256)
  } finally {
    await rm(file, { force: true })
  }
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
