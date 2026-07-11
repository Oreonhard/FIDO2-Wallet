import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)

async function runNode(args, env = {}) {
  const childEnv = { ...process.env, ...env }
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined) delete childEnv[name]
  }
  try {
    const result = await execFileAsync(process.execPath, args, {
      env: childEnv,
      timeout: 10_000,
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
      const code = typeof error.code === "number" ? error.code : 1
      return { exitCode: code, output: `${error.stdout}${error.stderr}` }
    }
    throw error
  }
}

test("Given required Node mismatch When doctor runs Then it fails without approval", async () => {
  const result = await runNode(["scripts/qa/doctor.mjs"], {
    QA_DOCTOR_NODE_VERSION: "v21.0.0",
    QA_DOCTOR_PNPM_VERSION: "10.14.0",
    QA_CONTAINER_RUNTIME: "unavailable",
    QA_IOS_AVAILABLE: "0",
    QA_ANDROID_AVAILABLE: "0",
  })

  assert.equal(result.exitCode, 1)
  assert.match(result.output, /REQUIRED_NODE_MISMATCH/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})

test("Given unavailable optional platforms When doctor runs Then it prints stable markers", async () => {
  const result = await runNode(["scripts/qa/doctor.mjs"], {
    QA_DOCTOR_NODE_VERSION: "v22.23.1",
    QA_DOCTOR_PNPM_VERSION: "10.14.0",
    QA_CONTAINER_RUNTIME: "unavailable",
    QA_IOS_AVAILABLE: "0",
    QA_ANDROID_AVAILABLE: "0",
  })

  assert.equal(result.exitCode, 0)
  assert.match(result.output, /CONTAINER_RUNTIME_UNAVAILABLE/u)
  assert.match(result.output, /IOS_DEVICE_UNAVAILABLE/u)
  assert.match(result.output, /ANDROID_DEVICE_UNAVAILABLE/u)
  assert.match(result.output, /DEV_RUNTIME_DECLARATION_OK/u)
  assert.match(result.output, /DEV_PACKAGE_MANAGER_DECLARATION_OK/u)
  assert.match(result.output, /PNPM_WORKSPACE_CONFIG_OK/u)
})

test("Given a pnpm 11 user agent When doctor runs Then it prevents a pnpm 10 false green", async () => {
  const result = await runNode(["scripts/qa/doctor.mjs"], {
    QA_DOCTOR_NODE_VERSION: "v22.23.1",
    QA_DOCTOR_PNPM_VERSION: undefined,
    QA_CONTAINER_RUNTIME: "unavailable",
    QA_IOS_AVAILABLE: "0",
    QA_ANDROID_AVAILABLE: "0",
    npm_config_user_agent: "pnpm/11.7.0 npm/? node/v22.23.1 darwin arm64",
    npm_lifecycle_event: "qa:doctor",
  })

  assert.equal(result.exitCode, 1)
  assert.match(result.output, /REQUIRED_PNPM_MISMATCH actual=11\.7\.0 expected=10\.14\.0/u)
  assert.doesNotMatch(result.output, /DOCTOR_OK|APPROVED/u)
})

test("Given a malformed pnpm user agent When doctor runs Then it fails without executable fallback", async () => {
  const result = await runNode(["scripts/qa/doctor.mjs"], {
    QA_DOCTOR_NODE_VERSION: "v22.23.1",
    QA_DOCTOR_PNPM_VERSION: undefined,
    npm_config_user_agent: "pnpm/not-a-version npm/? node/v22.23.1 darwin arm64",
    npm_lifecycle_event: "qa:doctor",
  })

  assert.equal(result.exitCode, 2)
  assert.match(result.output, /MALFORMED_PNPM_USER_AGENT/u)
  assert.doesNotMatch(result.output, /DOCTOR_OK|APPROVED/u)
})

test("Given a missing pnpm user agent When a package script invokes doctor Then it fails", async () => {
  const result = await runNode(["scripts/qa/doctor.mjs"], {
    QA_DOCTOR_NODE_VERSION: "v22.23.1",
    QA_DOCTOR_PNPM_VERSION: undefined,
    npm_config_user_agent: undefined,
    npm_lifecycle_event: "qa:doctor",
  })

  assert.equal(result.exitCode, 2)
  assert.match(result.output, /MISSING_PNPM_USER_AGENT/u)
  assert.doesNotMatch(result.output, /DOCTOR_OK|APPROVED/u)
})

test("Given direct node invocation When doctor resolves pnpm Then it runs the actual executable", async () => {
  const bin = await mkdtemp(join(tmpdir(), "todo1-doctor-pnpm-bin-"))
  const corepack = join(bin, "corepack")
  const pnpm = join(bin, "pnpm")
  await writeFile(corepack, "#!/bin/sh\nexit 99\n")
  await writeFile(pnpm, "#!/bin/sh\nprintf '10.14.0\\n'\n")
  await chmod(corepack, 0o755)
  await chmod(pnpm, 0o755)

  try {
    const result = await runNode(["scripts/qa/doctor.mjs"], {
      QA_DOCTOR_NODE_VERSION: "v22.23.1",
      QA_DOCTOR_PNPM_VERSION: undefined,
      QA_CONTAINER_RUNTIME: "unavailable",
      QA_IOS_AVAILABLE: "0",
      QA_ANDROID_AVAILABLE: "0",
      PATH: `${bin}:${process.env.PATH ?? ""}`,
      npm_config_user_agent: undefined,
      npm_lifecycle_event: undefined,
      npm_command: undefined,
      npm_execpath: undefined,
    })

    assert.equal(result.exitCode, 0)
    assert.match(result.output, /PNPM_VERSION_OK actual=10\.14\.0 expected=10\.14\.0/u)
    assert.match(result.output, /DOCTOR_OK/u)
  } finally {
    await rm(bin, { recursive: true, force: true })
  }
})

test("Given deferred phase gates When run Then they do not claim approval", async () => {
  const security = await runNode(["scripts/qa/phase-gate.mjs", "--gate", "security"])
  const live = await runNode(["scripts/qa/phase-gate.mjs", "--gate", "live"])

  assert.equal(security.exitCode, 1)
  assert.equal(live.exitCode, 1)
  assert.match(security.output, /SECURITY_QA_DEFERRED_PHASE_GATE/u)
  assert.match(live.output, /LIVE_QA_DEFERRED_PHASE_GATE/u)
  assert.doesNotMatch(`${security.output}${live.output}`, /APPROVED/u)
})

test("Given an empty root When doctor runs Then it rejects the argument", async () => {
  const result = await runNode(["scripts/qa/doctor.mjs", "--root", ""], {
    QA_DOCTOR_NODE_VERSION: "v22.23.1",
    QA_DOCTOR_PNPM_VERSION: "10.14.0",
  })

  assert.equal(result.exitCode, 2)
  assert.match(result.output, /INVALID_ROOT_ARGUMENT/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})

test("Given a whitespace root When doctor runs Then it rejects the argument", async () => {
  const result = await runNode(["scripts/qa/doctor.mjs", "--root", "   "], {
    QA_DOCTOR_NODE_VERSION: "v22.23.1",
    QA_DOCTOR_PNPM_VERSION: "10.14.0",
  })

  assert.equal(result.exitCode, 2)
  assert.match(result.output, /INVALID_ROOT_ARGUMENT/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})

test("Given malformed doctor args When doctor runs Then it rejects them", async () => {
  const cases = [["--root"], ["--unknown"], ["--root", ".", "--extra"]]

  for (const args of cases) {
    const result = await runNode(["scripts/qa/doctor.mjs", ...args], {
      QA_DOCTOR_NODE_VERSION: "v22.23.1",
      QA_DOCTOR_PNPM_VERSION: "10.14.0",
    })

    assert.equal(result.exitCode, 2)
    assert.match(result.output, /Usage: node scripts\/qa\/doctor\.mjs/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  }
})
