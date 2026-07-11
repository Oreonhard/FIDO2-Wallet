#!/usr/bin/env node

import { execFile } from "node:child_process"
import { readFile, stat } from "node:fs/promises"
import { join } from "node:path"
import process from "node:process"
import { promisify } from "node:util"
import { TOOLCHAIN_CONTRACT } from "./toolchain-contract.ts"

const execFileAsync = promisify(execFile)
const REQUIRED_PATHS = ["apps/server", "apps/ios", "apps/android", "packages/protocol"]
const REQUIRED_SCRIPTS = [
  "scripts/qa/detect-container-runtime.mjs",
  "scripts/qa/detect-ios-env.mjs",
  "scripts/qa/detect-android-env.mjs",
]
const REQUIRED_ROOT_SCRIPTS = [
  "test",
  "typecheck",
  "lint",
  "build",
  "qa:security",
  "qa:live",
  "qa:doctor",
]
const REQUIRED_WORKSPACE_CONFIG = [
  /^managePackageManagerVersions:\s*true\s*$/mu,
  /^pmOnFail:\s*download\s*$/mu,
  /^runtimeOnFail:\s*download\s*$/mu,
  /^savePrefix:\s*""\s*$/mu,
  /^confirmModulesPurge:\s*false\s*$/mu,
]

function parseRoot(args) {
  if (args.length === 0) return process.cwd()
  if (args.length === 2 && args[0] === "--root") {
    const root = args[1]
    if (typeof root !== "string" || root.trim().length === 0) {
      throw new Error("INVALID_ROOT_ARGUMENT root must contain a path")
    }
    return root
  }
  throw new Error("Usage: node scripts/qa/doctor.mjs [--root PATH]")
}

async function readJson(path) {
  const text = await readFile(path, "utf8")
  return JSON.parse(text)
}

async function pathExists(path) {
  try {
    await stat(path)
    return true
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") {
      return false
    }
    throw error
  }
}

async function pnpmVersion() {
  const forced = process.env["QA_DOCTOR_PNPM_VERSION"]
  if (forced !== undefined) return { version: forced, source: "test-seam" }

  const userAgent = process.env["npm_config_user_agent"]
  const packageManagerInvocation = [
    userAgent,
    process.env["npm_lifecycle_event"],
    process.env["npm_command"],
    process.env["npm_execpath"],
  ].some((value) => value !== undefined)

  if (packageManagerInvocation) {
    if (userAgent === undefined || userAgent.trim().length === 0) {
      throw new Error("MISSING_PNPM_USER_AGENT package-manager invocation did not provide one")
    }
    const match = /^pnpm\/([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)(?:\s|$)/u.exec(
      userAgent.trim(),
    )
    const version = match?.[1]
    if (version === undefined) {
      throw new Error(`MALFORMED_PNPM_USER_AGENT actual=${userAgent}`)
    }
    return { version, source: "npm_config_user_agent" }
  }

  const result = await execFileAsync("pnpm", ["--version"], { timeout: 10_000 })
  return { version: result.stdout.trim(), source: "pnpm-executable" }
}

async function runDetector(root, script) {
  const result = await execFileAsync(process.execPath, [join(root, script)], {
    env: process.env,
    timeout: 15_000,
  })
  return result.stdout.trim()
}

function recordFailure(failures, marker, details) {
  failures.push(marker)
  process.stderr.write(`${marker} ${details}\n`)
}

function recordResult(condition, markers, details, failures) {
  if (condition) {
    process.stdout.write(`${markers.ok} ${details}\n`)
    return
  }
  recordFailure(failures, markers.fail, details)
}

async function verifyPath(root, path, markers, failures) {
  try {
    const exists = await pathExists(join(root, path))
    recordResult(exists, markers, `path=${path}`, failures)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    recordFailure(failures, markers.fail, `path=${path} error=${message}`)
  }
}

async function verifyRoot(root, failures) {
  for (const path of REQUIRED_PATHS) {
    await verifyPath(
      root,
      path,
      { ok: "WORKSPACE_PATH_OK", fail: "WORKSPACE_PATH_MISSING" },
      failures,
    )
  }
  for (const script of REQUIRED_SCRIPTS) {
    await verifyPath(
      root,
      script,
      { ok: "DETECTION_SCRIPT_OK", fail: "DETECTION_SCRIPT_MISSING" },
      failures,
    )
  }

  const packageJson = await readJson(join(root, "package.json"))
  const scripts = packageJson.scripts ?? {}
  for (const script of REQUIRED_ROOT_SCRIPTS) {
    recordResult(
      typeof scripts[script] === "string",
      { ok: "ROOT_SCRIPT_OK", fail: "ROOT_SCRIPT_MISSING" },
      `name=${script}`,
      failures,
    )
  }
  recordResult(
    packageJson.packageManager === TOOLCHAIN_CONTRACT.packageManager,
    { ok: "PACKAGE_MANAGER_DECLARATION_OK", fail: "PACKAGE_MANAGER_DECLARATION_MISMATCH" },
    `expected=${TOOLCHAIN_CONTRACT.packageManager}`,
    failures,
  )

  const runtime = packageJson.devEngines?.runtime
  const runtimeMatches =
    runtime !== null &&
    typeof runtime === "object" &&
    !Array.isArray(runtime) &&
    runtime.name === TOOLCHAIN_CONTRACT.runtime.name &&
    runtime.version === TOOLCHAIN_CONTRACT.runtime.version &&
    runtime.onFail === TOOLCHAIN_CONTRACT.runtime.onFail
  recordResult(
    runtimeMatches,
    { ok: "DEV_RUNTIME_DECLARATION_OK", fail: "DEV_RUNTIME_DECLARATION_MISMATCH" },
    `expected=node@${TOOLCHAIN_CONTRACT.runtime.version} onFail=download`,
    failures,
  )

  const devPackageManager = packageJson.devEngines?.packageManager
  const devPackageManagerMatches =
    devPackageManager !== null &&
    typeof devPackageManager === "object" &&
    !Array.isArray(devPackageManager) &&
    devPackageManager.name === TOOLCHAIN_CONTRACT.devPackageManager.name &&
    devPackageManager.version === TOOLCHAIN_CONTRACT.devPackageManager.version &&
    devPackageManager.onFail === TOOLCHAIN_CONTRACT.devPackageManager.onFail
  recordResult(
    devPackageManagerMatches,
    {
      ok: "DEV_PACKAGE_MANAGER_DECLARATION_OK",
      fail: "DEV_PACKAGE_MANAGER_DECLARATION_MISMATCH",
    },
    `expected=pnpm@${TOOLCHAIN_CONTRACT.devPackageManager.version} onFail=download`,
    failures,
  )

  const nodeVersion = (await readFile(join(root, ".node-version"), "utf8")).trim()
  recordResult(
    nodeVersion === TOOLCHAIN_CONTRACT.runtime.version,
    { ok: "NODE_VERSION_DECLARATION_OK", fail: "NODE_VERSION_DECLARATION_MISMATCH" },
    `actual=${nodeVersion} expected=${TOOLCHAIN_CONTRACT.runtime.version}`,
    failures,
  )

  const workspaceConfig = await readFile(join(root, "pnpm-workspace.yaml"), "utf8")
  recordResult(
    REQUIRED_WORKSPACE_CONFIG.every((pattern) => pattern.test(workspaceConfig)),
    { ok: "PNPM_WORKSPACE_CONFIG_OK", fail: "PNPM_WORKSPACE_CONFIG_MISMATCH" },
    "managePackageManagerVersions=true pmOnFail=download runtimeOnFail=download savePrefix=empty confirmModulesPurge=false",
    failures,
  )

  const compose = await readFile(join(root, "compose.yaml"), "utf8")
  recordResult(
    /image:\s*postgres:16\b/u.test(compose),
    { ok: "POSTGRES_16_COMPOSE_DECLARATION_OK", fail: "POSTGRES_16_COMPOSE_DECLARATION_MISSING" },
    `image=${TOOLCHAIN_CONTRACT.postgresImage}`,
    failures,
  )
}

async function verifyToolchain(failures) {
  const nodeVersion = process.env["QA_DOCTOR_NODE_VERSION"] ?? process.version
  recordResult(
    nodeVersion.replace(/^v/u, "") === TOOLCHAIN_CONTRACT.runtime.version,
    { ok: "NODE_VERSION_OK", fail: "REQUIRED_NODE_MISMATCH" },
    `actual=${nodeVersion} expected=${TOOLCHAIN_CONTRACT.runtime.version}`,
    failures,
  )

  const pnpm = await pnpmVersion()
  recordResult(
    pnpm.version === TOOLCHAIN_CONTRACT.pnpmVersion,
    { ok: "PNPM_VERSION_OK", fail: "REQUIRED_PNPM_MISMATCH" },
    `actual=${pnpm.version} expected=${TOOLCHAIN_CONTRACT.pnpmVersion} source=${pnpm.source}`,
    failures,
  )
}

async function main() {
  const root = parseRoot(process.argv.slice(2))
  const failures = []
  await verifyToolchain(failures)
  await verifyRoot(root, failures)

  for (const script of REQUIRED_SCRIPTS) {
    process.stdout.write(`${await runDetector(root, script)}\n`)
  }

  if (failures.length > 0) {
    process.exitCode = 1
    return
  }
  process.stdout.write("DOCTOR_OK\n")
}

await main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(`ERROR ${message}\n`)
  process.exitCode = 2
})
