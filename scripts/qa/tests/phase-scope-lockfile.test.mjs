import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const CLI = resolve("scripts/qa/assert-phase-scope.mjs")

async function runFixture(changedFiles, { declaresLockfile = true, planLine } = {}) {
  const root = await mkdtemp(join(tmpdir(), "phase-scope-lockfile-"))
  const plan = join(root, "lockfile-phase-01-plan.md")
  const ledger = join(root, "ledger.jsonl")

  try {
    await writeFile(
      plan,
      planLine ??
        (declaresLockfile
          ? "- [ ] 1. Bootstrap `pnpm-lock.yaml`\n"
          : "- [ ] 1. Bootstrap workspace\n"),
    )
    await writeFile(
      ledger,
      `${JSON.stringify({ event: "task-completed", plan, task: "1", changed_files: changedFiles })}\n`,
    )

    try {
      const result = await execFileAsync(
        process.execPath,
        [CLI, "--phase-plan", plan, "--ledger", ledger],
        { timeout: 10_000 },
      )
      return { exitCode: 0, output: `${result.stdout}${result.stderr}` }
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
        }
      }
      throw error
    }
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

test("Given a declared pnpm lockfile When completion is validated Then the CLI approves", async () => {
  const result = await runFixture(["pnpm-lock.yaml"])

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope/u)
})

test("Given no changed files When the same completion is validated Then the CLI approves", async () => {
  const result = await runFixture([])

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope/u)
})

test("Given a declared directory root with a trailing slash When completion is validated Then the CLI approves", async () => {
  const result = await runFixture(["packages/protocol/"], {
    planLine: "- [ ] 1. Bootstrap `packages/protocol`\n",
  })

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /APPROVED phase scope/u)
})

test("Given another root YAML file When completion is validated Then the CLI rejects it", async () => {
  const result = await runFixture(["other.yaml"])

  assert.equal(result.exitCode, 2)
  assert.match(result.output, /out-of-contract changed_files path/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})

test("Given an undeclared pnpm lockfile When completion is validated Then the CLI rejects it", async () => {
  const result = await runFixture(["pnpm-lock.yaml"], { declaresLockfile: false })

  assert.equal(result.exitCode, 2)
  assert.match(result.output, /out-of-contract changed_files path/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})
