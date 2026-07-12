import assert from "node:assert/strict"
import { test } from "node:test"
import { runPhaseScopeFixture } from "./helpers/phase-scope-fixture.mjs"

test("Given a shared ledger with other plans When Phase 02 is selected Then only matching plan records are validated", async () => {
  const result = await runPhaseScopeFixture(({ nonexistentPlan, phase01Plan, phase02Plan }) => [
    {
      event: "not a valid event for this tool",
      plan: phase01Plan,
      task: "not a valid task for this tool",
      changed_files: ["outside/product-source.ts"],
    },
    {
      event: "task-completed",
      plan: phase02Plan,
      task: "3",
      changed_files: ["phase2/allowed"],
    },
    {
      event: "task-completed",
      plan: phase01Plan,
      task: "99",
      changed_files: ["../escape"],
    },
    {
      event: "not a valid event for this tool",
      plan: nonexistentPlan,
      task: "not a valid task for this tool",
      changed_files: ["outside/product-source.ts"],
    },
  ])

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope \(1 ledger records\)/u)
})

test("Given selected-plan symlink alias records When they violate scope Then every violation is rejected", async (t) => {
  const cases = [
    {
      name: "denied task",
      recordsForPlans: ({ phase02Alias, phase02Plan }) => [
        { event: "task-completed", plan: phase02Plan, task: "3", changed_files: [] },
        { event: "task-completed", plan: phase02Alias, task: "99", changed_files: [] },
      ],
      options: { denied: "99" },
      expected: /denied task id/u,
    },
    {
      name: "out-of-plan task",
      recordsForPlans: ({ phase02Alias, phase02Plan }) => [
        { event: "task-completed", plan: phase02Plan, task: "3", changed_files: [] },
        { event: "task-completed", plan: phase02Alias, task: "99", changed_files: [] },
      ],
      options: {},
      expected: /out-of-plan task id/u,
    },
    {
      name: "out-of-contract changed file",
      recordsForPlans: ({ phase02Alias, phase02Plan }) => [
        { event: "task-completed", plan: phase02Plan, task: "3", changed_files: [] },
        {
          event: "task-completed",
          plan: phase02Alias,
          task: "3",
          changed_files: ["outside/file.ts"],
        },
      ],
      options: {},
      expected: /out-of-contract changed_files path/u,
    },
    {
      name: "bad completion order",
      recordsForPlans: ({ phase02Alias, phase02Plan }) => [
        { event: "task-completed", plan: phase02Alias, task: "4", changed_files: [] },
        { event: "task-completed", plan: phase02Alias, task: "3", changed_files: [] },
        { event: "task-completed", plan: phase02Plan, task: "3", changed_files: [] },
        { event: "task-completed", plan: phase02Plan, task: "4", changed_files: [] },
      ],
      options: { requireBefore: "3:4" },
      expected: /bad completion order/u,
    },
  ]

  for (const { name, recordsForPlans, options, expected } of cases) {
    await t.test(name, async () => {
      const result = await runPhaseScopeFixture(recordsForPlans, options)
      assert.equal(result.exitCode, 2, result.output)
      assert.match(result.output, expected)
      assert.doesNotMatch(result.output, /APPROVED/u)
    })
  }
})

test("Given selected-plan remediation records When they use auxiliary task names Then changed files are still validated", async () => {
  const result = await runPhaseScopeFixture(({ phase02Plan }) => [
    {
      event: "remediation-completed",
      plan: phase02Plan,
      task: "wave1/composition-test-split",
      changed_files: ["phase2/allowed"],
    },
  ])

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope \(1 ledger records\)/u)
})

test("Given the selected phase plan is a symlink When its target record is valid Then the record is approved", async () => {
  const result = await runPhaseScopeFixture(
    ({ phase02Plan }) => [
      { event: "task-completed", plan: phase02Plan, task: "3", changed_files: [] },
    ],
    { selectAlias: true },
  )

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope \(1 ledger records\)/u)
})

test("Given no records for the selected plan When Phase 02 is selected Then the CLI rejects the ledger explicitly", async () => {
  const result = await runPhaseScopeFixture(({ phase01Plan }) => [
    {
      event: "task-completed",
      plan: phase01Plan,
      task: "1",
      changed_files: ["phase1/allowed"],
    },
  ])

  assert.equal(result.exitCode, 2)
  assert.match(result.output, /no ledger records match selected phase plan/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})

test("Given selected-plan violations When Phase 02 is selected Then denied changed-file and order checks still fail", async () => {
  const cases = [
    {
      name: "denied task",
      recordsForPlans: ({ phase02Plan }) => [
        { event: "task-completed", plan: phase02Plan, task: "3", changed_files: [] },
      ],
      options: { denied: "3" },
      expected: /denied task id/u,
    },
    {
      name: "out-of-plan task",
      recordsForPlans: ({ phase02Plan }) => [
        { event: "task-completed", plan: phase02Plan, task: "5", changed_files: [] },
      ],
      options: {},
      expected: /out-of-plan task id/u,
    },
    {
      name: "out-of-contract changed file",
      recordsForPlans: ({ phase02Plan }) => [
        {
          event: "task-completed",
          plan: phase02Plan,
          task: "3",
          changed_files: ["outside/file.ts"],
        },
      ],
      options: {},
      expected: /out-of-contract changed_files path/u,
    },
    {
      name: "bad completion order",
      recordsForPlans: ({ phase02Plan }) => [
        { event: "task-completed", plan: phase02Plan, task: "4", changed_files: [] },
        { event: "task-completed", plan: phase02Plan, task: "3", changed_files: [] },
      ],
      options: { requireBefore: "3:4" },
      expected: /bad completion order/u,
    },
  ]

  for (const { name, recordsForPlans, options, expected } of cases) {
    const result = await runPhaseScopeFixture(recordsForPlans, options)
    assert.equal(result.exitCode, 2, `${name}\n${result.output}`)
    assert.match(result.output, expected, name)
    assert.doesNotMatch(result.output, /APPROVED/u, name)
  }
})

test("Given malformed JSON in another phase When Phase 02 is selected Then parsing still fails globally", async () => {
  const result = await runPhaseScopeFixture(({ phase02Plan }) => [
    "{nope}",
    {
      event: "task-completed",
      plan: phase02Plan,
      task: "3",
      changed_files: ["phase2/allowed"],
    },
  ])

  assert.equal(result.exitCode, 2)
  assert.match(result.output, /malformed JSON at ledger line 1/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})
