import assert from "node:assert/strict"
import { test } from "node:test"
import { runPhaseScopeFixture } from "./helpers/phase-scope-fixture.mjs"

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

test("Given auxiliary review metadata without changed files When Phase 02 is selected Then non-completion records remain allowed", async () => {
  const result = await runPhaseScopeFixture(({ phase02Plan }) => [
    { event: "review-note", plan: phase02Plan, task: "wave1/scope-check" },
    { event: "verification-note", plan: phase02Plan, task: "wave1/qa-check" },
  ])

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope \(2 ledger records\)/u)
})
