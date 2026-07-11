import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const FIXTURE_FILES = [
  "package.json",
  "pnpm-workspace.yaml",
  ".node-version",
  "compose.yaml",
  "scripts/qa/detect-container-runtime.mjs",
  "scripts/qa/detect-ios-env.mjs",
  "scripts/qa/detect-android-env.mjs",
]
const FIXTURE_PATHS = ["apps/server", "apps/ios", "apps/android", "packages/protocol"]
const PASSING_ENV = {
  QA_DOCTOR_NODE_VERSION: "v22.23.1",
  QA_DOCTOR_PNPM_VERSION: "10.14.0",
  QA_CONTAINER_RUNTIME: "unavailable",
  QA_IOS_AVAILABLE: "0",
  QA_ANDROID_AVAILABLE: "0",
}

async function runDoctor(root, env = PASSING_ENV) {
  try {
    const result = await execFileAsync(
      process.execPath,
      ["scripts/qa/doctor.mjs", "--root", root],
      { env: { ...process.env, ...env }, timeout: 10_000 },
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
}

async function createFixture() {
  const root = await mkdtemp(join(tmpdir(), "todo1-doctor-boundary-"))
  for (const path of FIXTURE_PATHS) await mkdir(join(root, path), { recursive: true })
  for (const path of FIXTURE_FILES) {
    const target = join(root, path)
    await mkdir(dirname(target), { recursive: true })
    await copyFile(resolve(path), target)
  }
  return root
}

test("Given a pnpm mismatch When doctor runs Then it fails without approval", async () => {
  const result = await runDoctor(process.cwd(), {
    ...PASSING_ENV,
    QA_DOCTOR_PNPM_VERSION: "11.7.0",
  })

  assert.equal(result.exitCode, 1)
  assert.match(result.output, /REQUIRED_PNPM_MISMATCH/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})

test("Given a runtime declaration mismatch When doctor runs Then it fails", async () => {
  const root = await createFixture()
  try {
    const packagePath = join(root, "package.json")
    const packageJson = JSON.parse(await readFile(packagePath, "utf8"))
    await writeFile(
      packagePath,
      `${JSON.stringify({ ...packageJson, devEngines: { runtime: { name: "node", version: "21.0.0", onFail: "download" } } }, null, 2)}\n`,
    )

    const result = await runDoctor(root)

    assert.equal(result.exitCode, 1)
    assert.match(result.output, /DEV_RUNTIME_DECLARATION_MISMATCH/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test("Given a package manager declaration mismatch When doctor runs Then it fails", async () => {
  const root = await createFixture()
  try {
    const packagePath = join(root, "package.json")
    const packageJson = JSON.parse(await readFile(packagePath, "utf8"))
    await writeFile(
      packagePath,
      `${JSON.stringify({ ...packageJson, devEngines: { ...packageJson.devEngines, packageManager: { name: "pnpm", version: "11.7.0", onFail: "download" } } }, null, 2)}\n`,
    )

    const result = await runDoctor(root)

    assert.equal(result.exitCode, 1)
    assert.match(result.output, /DEV_PACKAGE_MANAGER_DECLARATION_MISMATCH/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test("Given a workspace config mismatch When doctor runs Then it fails", async () => {
  const root = await createFixture()
  try {
    await writeFile(join(root, "pnpm-workspace.yaml"), 'packages:\n  - "apps/*"\n')

    const result = await runDoctor(root)

    assert.equal(result.exitCode, 1)
    assert.match(result.output, /PNPM_WORKSPACE_CONFIG_MISMATCH/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test("Given a required path is absent When doctor runs Then it fails", async () => {
  const root = await createFixture()
  try {
    await rm(join(root, "apps/server"), { recursive: true })

    const result = await runDoctor(root)

    assert.equal(result.exitCode, 1)
    assert.match(result.output, /WORKSPACE_PATH_MISSING path=apps\/server/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test("Given PostgreSQL 16 is absent When doctor runs Then it fails", async () => {
  const root = await createFixture()
  try {
    await writeFile(join(root, "compose.yaml"), "services:\n  postgres:\n    image: postgres:15\n")

    const result = await runDoctor(root)

    assert.equal(result.exitCode, 1)
    assert.match(result.output, /POSTGRES_16_COMPOSE_DECLARATION_MISSING/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
