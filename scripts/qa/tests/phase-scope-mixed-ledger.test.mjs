import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const CLI = resolve("scripts/qa/assert-phase-scope.mjs")

async function runFixture(recordsForPlans, options = {}) {
  const root = await mkdtemp(join(tmpdir(), "phase-scope-mixed-ledger-"))
  const phase01Plan = join(root, "demo-phase-01-plan.md")
  const phase02Plan = join(root, "demo-phase-02-plan.md")
  const phase02Alias = join(root, "alias-phase-02-plan.md")
  const nonexistentPlan = join(root, "missing-phase-03-plan.md")
  const ledger = join(root, "ledger.jsonl")

  try {
    await writeFile(phase01Plan, "- [ ] 1. Phase one `phase1/allowed`\n")
    await writeFile(
      phase02Plan,
      ["- [ ] 3. Phase two `phase2/allowed`", "- [ ] 4. Later phase two `phase2/later`", ""].join(
        "\n",
      ),
    )
    await symlink(phase02Plan, phase02Alias)
    const records =
      typeof recordsForPlans === "function"
        ? recordsForPlans({ nonexistentPlan, phase01Plan, phase02Alias, phase02Plan })
        : recordsForPlans
    await writeFile(
      ledger,
      `${records
        .map((record) => (typeof record === "string" ? record : JSON.stringify(record)))
        .join("\n")}\n`,
    )

    const selectedPlan = options.selectAlias ? phase02Alias : phase02Plan
    const args = [CLI, "--phase-plan", selectedPlan, "--ledger", ledger]
    if (options.denied) args.push("--deny-original-ids", options.denied)
    if (options.requireBefore) args.push("--require-before", options.requireBefore)
    try {
      const result = await execFileAsync(process.execPath, args, { timeout: 10_000 })
      return {
        exitCode: 0,
        output: `${result.stdout}${result.stderr}`,
        phase01Plan,
        phase02Alias,
        phase02Plan,
      }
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
          phase01Plan,
          phase02Alias,
          phase02Plan,
        }
      }
      throw error
    }
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

test("Given a shared ledger with other plans When Phase 02 is selected Then only matching plan records are validated", async () => {
  const result = await runFixture(({ nonexistentPlan, phase01Plan, phase02Plan }) => [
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
      const result = await runFixture(recordsForPlans, options)
      assert.equal(result.exitCode, 2, result.output)
      assert.match(result.output, expected)
      assert.doesNotMatch(result.output, /APPROVED/u)
    })
  }
})

test("Given the selected phase plan is a symlink When its target record is valid Then the record is approved", async () => {
  const result = await runFixture(
    ({ phase02Plan }) => [
      { event: "task-completed", plan: phase02Plan, task: "3", changed_files: [] },
    ],
    { selectAlias: true },
  )

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope \(1 ledger records\)/u)
})

test("Given no records for the selected plan When Phase 02 is selected Then the CLI rejects the ledger explicitly", async () => {
  const result = await runFixture(({ phase01Plan }) => [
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
    const result = await runFixture(recordsForPlans, options)
    assert.equal(result.exitCode, 2, `${name}\n${result.output}`)
    assert.match(result.output, expected, name)
    assert.doesNotMatch(result.output, /APPROVED/u, name)
  }
})

test("Given malformed JSON in another phase When Phase 02 is selected Then parsing still fails globally", async () => {
  const result = await runFixture(({ phase02Plan }) => [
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
