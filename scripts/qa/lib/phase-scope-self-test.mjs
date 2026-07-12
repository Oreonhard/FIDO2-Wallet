import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, relative } from "node:path"
import process from "node:process"
import { CliError, parseArgs, validateFiles } from "./phase-scope-contract.mjs"
import { badCases, duplicateCases, MALFORMED_REQUIREMENTS } from "./phase-scope-self-test-cases.mjs"

function planText() {
  return [
    "- [ ] 1. Bootstrap `scripts/qa`, `apps/server`, `apps/ios`, and `apps/android`",
    "- [ ] 2. Protocol `packages/protocol`",
    '- [ ] F1. Scope `test -z "$(find apps/server/src apps/ios/PRFWallet apps/android/src/main -type f 2>/dev/null)"`',
    "- [ ] F2. Later `test -z \"$(find .omo/evidence/demo -maxdepth 1 -type f \\( -name 'later-*' \\) -print 2>/dev/null)\"`",
    "",
  ].join("\n")
}

function goodRecords(planReference) {
  return [
    { event: "work-selected", plan: planReference, task: "phase-01/selection" },
    { event: "task-started", plan: planReference, task: "1/foo.bar_baz-9" },
    {
      event: "task-completed",
      plan: planReference,
      task: "1/bootstrap",
      changed_files: [
        "scripts/qa/assert-phase-scope.mjs",
        "apps/server",
        "apps/server/package.json",
        "apps/ios",
        "apps/ios/README.md",
        "apps/android",
        "apps/android/build.gradle.kts",
        ".omo/evidence/demo/allowed.txt",
      ],
    },
    {
      event: "task-completed",
      plan: planReference,
      task: "2",
      changed_files: ["packages/protocol/src/index.ts"],
    },
  ]
}

async function writeRecords(ledger, records) {
  await writeFile(ledger, `${records.map((record) => JSON.stringify(record)).join("\n")}\n`)
}

async function assertBadCases(plan, ledger, planReference, good) {
  for (const [name, text, expected] of badCases(planReference, good)) {
    await writeFile(ledger, text.endsWith("\n") ? text : `${text}\n`)
    try {
      await validateFiles({
        phasePlan: plan,
        ledger,
        denied: ["99"],
        requirements: [{ before: ["1"], after: "2" }],
      })
    } catch (error) {
      if (expected.test(error instanceof Error ? error.message : String(error))) continue
    }
    throw new CliError(`self-test case did not fail correctly: ${name}`)
  }
}

function assertDuplicateArgs(plan, ledger) {
  for (const args of duplicateCases(plan, ledger)) {
    try {
      parseArgs(args)
    } catch (error) {
      if (/may be specified once/u.test(error instanceof Error ? error.message : String(error)))
        continue
    }
    throw new CliError(`self-test duplicate flag was accepted: ${args[0]}`)
  }
}

function assertMalformedRequirements() {
  for (const value of MALFORMED_REQUIREMENTS) {
    try {
      parseArgs(["--self-test", "--require-before", value])
    } catch (error) {
      if (
        /malformed --require-before/u.test(error instanceof Error ? error.message : String(error))
      )
        continue
    }
    throw new CliError(`self-test malformed requirement was accepted: ${value}`)
  }
}

export async function runSelfTest(injectDeniedId) {
  const root = await mkdtemp(join(tmpdir(), "assert-phase-scope-"))
  try {
    const plan = join(root, "demo-phase-01-plan.md")
    const ledger = join(root, "ledger.jsonl")
    const planReference = relative(process.cwd(), plan)
    await writeFile(plan, planText())

    const good = goodRecords(planReference)
    const records = injectDeniedId
      ? [
          {
            event: "task-completed",
            plan: planReference,
            task: injectDeniedId,
            changed_files: ["scripts/qa/x.mjs"],
          },
        ]
      : good
    await writeRecords(ledger, records)
    await validateFiles({
      phasePlan: plan,
      ledger,
      denied: [injectDeniedId ?? "99"],
      requirements: [{ before: ["1"], after: "2" }],
    })
    if (injectDeniedId) throw new CliError(`injected denied id was not rejected: ${injectDeniedId}`)

    await writeRecords(ledger, [
      { event: "task-completed", plan: planReference, task: "1/empty-files", changed_files: [] },
      { event: "task-started", plan: planReference, task: "2/metadata-only" },
    ])
    await validateFiles({ phasePlan: plan, ledger, denied: ["99"], requirements: [] })
    await assertBadCases(plan, ledger, planReference, good)
    await writeRecords(ledger, [
      { event: "task-completed", plan: planReference, task: "1", changed_files: [] },
    ])
    try {
      await validateFiles({
        phasePlan: plan,
        ledger,
        denied: ["99"],
        requirements: [{ before: ["1"], after: "1" }],
      })
      throw new CliError("self-test strict completion order was accepted")
    } catch (error) {
      if (!/bad completion order/u.test(error instanceof Error ? error.message : String(error)))
        throw error
    }
    assertDuplicateArgs(plan, ledger)
    assertMalformedRequirements()
    process.stdout.write("APPROVED phase scope self-test (64 cases)\n")
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}
