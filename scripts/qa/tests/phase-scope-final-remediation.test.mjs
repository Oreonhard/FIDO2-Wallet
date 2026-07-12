import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"
import { runPhaseScopeFixture } from "./helpers/phase-scope-fixture.mjs"

const execFileAsync = promisify(execFile)
const PHASE05_PLAN = ".omo/plans/fido2-prf-cloud-wallet-phase-05-lifecycle-hardening.md"
const LEDGER = ".omo/start-work/ledger.jsonl"

async function runScope(args) {
  try {
    const result = await execFileAsync(process.execPath, args, { timeout: 10_000 })
    return { exitCode: 0, output: `${result.stdout}${result.stderr}` }
  } catch (error) {
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      "stdout" in error &&
      "stderr" in error
    ) {
      const exitCode = typeof error.code === "number" ? error.code : 1
      return { exitCode, output: `${error.stdout}${error.stderr}` }
    }
    throw error
  }
}

async function runPhase05FinalGateFixture(records, denied = "F1,F2,F3,F4") {
  const root = await mkdtemp(join(tmpdir(), "phase-scope-final-gate-"))
  const plan = join(root, "fixture-phase-05-plan.md")
  const ledger = join(root, "ledger.jsonl")
  try {
    await writeFile(
      plan,
      [
        "- [ ] P05-F1. Plan compliance `scripts/qa`",
        "- [ ] P05-F2. Code quality `scripts/qa`",
        "- [ ] P05-F3. Manual QA `scripts/qa`",
        "- [ ] P05-F4. Scope fidelity `scripts/qa`",
        "",
      ].join("\n"),
    )
    await writeFile(
      ledger,
      `${records.map((record) => JSON.stringify({ ...record, plan })).join("\n")}\n`,
    )
    return await runScope([
      "scripts/qa/assert-phase-scope.mjs",
      "--phase-plan",
      plan,
      "--ledger",
      ledger,
      "--deny-original-ids",
      denied,
    ])
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

function finalGateRecord(overrides = {}) {
  return {
    event: "final-gate-completed",
    plan: PHASE05_PLAN,
    task: "P05-F1",
    verdict: "confirmed",
    artifact: ".omo/evidence/fido2-prf-cloud-wallet/phase-05-order.md",
    cleanup: ["temporary probes removed"],
    ...overrides,
  }
}

function approvedLedgerRecordCount(output) {
  const match = /^APPROVED phase scope \((\d+) ledger records\)\n$/u.exec(output)
  assert.ok(match, output)

  const count = Number.parseInt(match[1], 10)
  assert.ok(count > 0, output)
  return count
}

test("Given current Phase 05 final-gate ledger rows When exact P05-F1 and P05-F4 gates run Then they remain non-product and pass", async () => {
  const cases = [
    [
      "P05-F1",
      [
        "scripts/qa/assert-phase-scope.mjs",
        "--phase-plan",
        PHASE05_PLAN,
        "--ledger",
        LEDGER,
        "--require-before",
        "12,13,14:15",
        "--require-before",
        "15:16",
      ],
    ],
    [
      "P05-F4",
      [
        "scripts/qa/assert-phase-scope.mjs",
        "--phase-plan",
        PHASE05_PLAN,
        "--ledger",
        LEDGER,
        "--deny-original-ids",
        "17,18,19,20,21,22,F1,F2,F3,F4",
      ],
    ],
  ]
  let approvedCount

  for (const [name, args] of cases) {
    const result = await runScope(args)

    assert.equal(result.exitCode, 0, `${name}\n${result.output}`)
    const count = approvedLedgerRecordCount(result.output)
    approvedCount ??= count
    assert.equal(count, approvedCount, `${name}\n${result.output}`)
  }
})

test("Given remediation-completed without changed files When Phase 02 is selected Then the CLI rejects the remediation claim", async (t) => {
  const cases = [
    { name: "missing changed_files", record: { event: "remediation-completed" } },
    { name: "empty changed_files", record: { event: "remediation-completed", changed_files: [] } },
  ]

  for (const { name, record } of cases) {
    await t.test(name, async () => {
      const result = await runPhaseScopeFixture(({ phase02Plan }) => [
        { plan: phase02Plan, task: "wave1/composition-test-split", ...record },
      ])

      assert.equal(result.exitCode, 2, result.output)
      assert.match(result.output, /remediation-completed requires non-empty changed_files array/u)
      assert.doesNotMatch(result.output, /APPROVED/u)
    })
  }
})

test("Given denied IDs in slash-delimited task segments When Phase 02 is selected Then every segment is rejected", async (t) => {
  const deniedIds = ["17", "18", "19", "20", "21", "22", "F1", "F2", "F3", "F4", "3"]

  for (const deniedId of deniedIds) {
    await t.test(`denied ${deniedId}`, async () => {
      const result = await runPhaseScopeFixture(
        ({ phase02Plan }) => [
          { event: "task-started", plan: phase02Plan, task: `wave1/${deniedId}` },
        ],
        { denied: deniedId },
      )

      assert.equal(result.exitCode, 2, result.output)
      assert.match(result.output, /denied task id/u)
      assert.doesNotMatch(result.output, /APPROVED/u)
    })
  }
})

test("Given final-gate-completed records When task or receipt shape is invalid Then Phase 05 rejects them", async (t) => {
  const cases = [
    { name: "original F1 alias", record: finalGateRecord({ task: "F1" }), expected: /denied/u },
    {
      name: "hidden denied segment",
      record: finalGateRecord({ task: "P05-F1/F1" }),
      expected: /denied/u,
    },
    {
      name: "non-final task",
      record: finalGateRecord({ task: "12" }),
      expected: /exact plan-declared P05-F1\.\.P05-F4/u,
      denied: "F1,F2,F3,F4,17,18,19,20,21,22",
    },
    {
      name: "unconfirmed verdict",
      record: finalGateRecord({ verdict: "APPROVED" }),
      expected: /requires verdict=confirmed/u,
    },
    {
      name: "missing artifact",
      record: finalGateRecord({ artifact: undefined }),
      expected: /requires artifact/u,
    },
    {
      name: "empty cleanup",
      record: finalGateRecord({ cleanup: [] }),
      expected: /requires cleanup/u,
    },
  ]

  for (const { name, record, expected, denied } of cases) {
    await t.test(name, async () => {
      const result = await runPhase05FinalGateFixture([record], denied)

      assert.equal(result.exitCode, 2, result.output)
      assert.match(result.output, expected)
      assert.doesNotMatch(result.output, /APPROVED/u)
    })
  }
})

test("Given auxiliary review metadata without changed files When Phase 02 is selected Then non-completion records remain allowed", async () => {
  const result = await runPhaseScopeFixture(({ phase02Plan }) => [
    { event: "review-note", plan: phase02Plan, task: "wave1/scope-check" },
    { event: "verification-note", plan: phase02Plan, task: "wave1/qa-check" },
  ])

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope \(2 ledger records\)/u)
})
