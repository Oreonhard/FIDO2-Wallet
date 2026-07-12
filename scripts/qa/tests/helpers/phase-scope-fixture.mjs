import { execFile } from "node:child_process"
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const CLI = resolve("scripts/qa/assert-phase-scope.mjs")

export async function runPhaseScopeFixture(recordsForPlans, options = {}) {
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

    return await executeFixture({
      ledger,
      options,
      phase01Plan,
      phase02Alias,
      phase02Plan,
      selectedPlan: options.selectAlias ? phase02Alias : phase02Plan,
    })
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

async function executeFixture(context) {
  const args = [CLI, "--phase-plan", context.selectedPlan, "--ledger", context.ledger]
  if (context.options.denied) args.push("--deny-original-ids", context.options.denied)
  if (context.options.requireBefore) args.push("--require-before", context.options.requireBefore)
  try {
    const result = await execFileAsync(process.execPath, args, { timeout: 10_000 })
    return fixtureResult(0, `${result.stdout}${result.stderr}`, context)
  } catch (error) {
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      "stdout" in error &&
      "stderr" in error
    ) {
      const exitCode = typeof error.code === "number" ? error.code : 1
      return fixtureResult(exitCode, `${error.stdout}${error.stderr}`, context)
    }
    throw error
  }
}

function fixtureResult(exitCode, output, context) {
  return {
    exitCode,
    output,
    phase01Plan: context.phase01Plan,
    phase02Alias: context.phase02Alias,
    phase02Plan: context.phase02Plan,
  }
}
