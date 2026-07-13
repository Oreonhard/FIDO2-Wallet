import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, readFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const SECRET_SCAN_SCRIPT = "scripts/qa/secret-scan.sh"
const RAW_SENTINEL = ["ULW", "FORBIDDEN", "PRF", "OUTPUT", "SENTINEL"].join("_")

async function runSecretScan(args, env = {}) {
  try {
    const result = await execFileAsync("bash", [SECRET_SCAN_SCRIPT, ...args], {
      env: { ...process.env, ...env },
      timeout: 20_000,
    })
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
}

test("Given a clean workspace When secret scan runs Then it passes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-secret-clean-"))
  const evidence = join(dir, "evidence.txt")
  try {
    const result = await runSecretScan(["--evidence", evidence])
    const report = await readFile(evidence, "utf8")

    assert.equal(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=PASS$/mu)
    assert.doesNotMatch(report, /^RESULT=REJECTED$/mu)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given injected forbidden material When secret scan runs Then it rejects without writing the raw value", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-secret-injected-"))
  const evidence = join(dir, "evidence.txt")
  try {
    const result = await runSecretScan(["--evidence", evidence], {
      ULW_INJECT_FORBIDDEN_SECRET: "1",
    })
    const report = await readFile(evidence, "utf8")

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=REJECTED$/mu)
    assert.doesNotMatch(report, /^RESULT=PASS$/mu)
    assert.doesNotMatch(report, /APPROVED/u)
    assert.doesNotMatch(report, new RegExp(RAW_SENTINEL, "u"))
    assert.match(report, /value_length=/u)
    assert.match(report, /value_sha256=/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given an extra root with a non-optional fs error When secret scan runs Then it fails closed", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-secret-unreadable-"))
  const evidence = join(dir, "evidence.txt")
  const tooLongRoot = join(dir, "x".repeat(10_000))
  try {
    const result = await runSecretScan(["--evidence", evidence], {
      TODO18_SECRET_SCAN_EXTRA_ROOTS: tooLongRoot,
    })
    const report = await readFile(evidence, "utf8")

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=REJECTED$/mu)
    assert.doesNotMatch(report, /^RESULT=PASS$/mu)
    assert.doesNotMatch(report, /APPROVED/u)
    assert.match(report, /scan_errors=1/u)
    assert.match(report, /scan_error op=stat_or_readdir/u)
    assert.match(report, /code=ENAMETOOLONG/u)
    assert.doesNotMatch(report, new RegExp(RAW_SENTINEL, "u"))
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
