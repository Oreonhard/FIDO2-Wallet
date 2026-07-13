import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const IOS_SCRIPT = "scripts/qa/ios-prf-smoke.sh"
const ANDROID_SCRIPT = "scripts/qa/android-prf-smoke.sh"
const ANDROID_CERT =
  "D4:52:31:0B:98:4E:B2:65:68:9B:3E:49:E0:35:C5:32:0B:13:0A:72:78:0D:03:D4:6D:1E:10:70:41:02:8A:5D"

async function writeExecutable(path, body) {
  await writeFile(path, `#!/usr/bin/env bash\nset -euo pipefail\n${body}\n`, { mode: 0o755 })
}

const SECRET_SENTINEL = "SECRET=todo17-native-secret"
const PRF_OUTPUT_SENTINEL = "PRF_OUTPUT=todo17-native-output"

async function runShell(script, evidence, env) {
  try {
    const result = await execFileAsync("bash", [script, "--real", "--evidence", evidence], {
      env: { ...process.env, ANDROID_HOME: "", ANDROID_SDK_ROOT: "", ...env },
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
      return {
        exitCode: typeof error.code === "number" ? error.code : 1,
        output: `${error.stdout}${error.stderr}`,
      }
    }
    throw error
  }
}

function iosEnv(dir, command) {
  return {
    PATH: `${dir}:${process.env.PATH}`,
    IOS_PRF_SMOKE_DEVICE_ID: "todo17-device",
    IOS_PRF_SMOKE_RP_ID: "example.test",
    IOS_PRF_SMOKE_ORIGIN: "https://example.test",
    IOS_PRF_SMOKE_ASSOCIATED_DOMAIN: "webcredentials:example.test",
    IOS_PRF_SMOKE_NATIVE_COMMAND: command,
  }
}

function androidEnv(dir, command) {
  return {
    PATH: `${dir}:${process.env.PATH}`,
    ANDROID_PRF_SMOKE_SERIAL: "todo17-device",
    ANDROID_PRF_SMOKE_RP_ID: "example.test",
    ANDROID_PRF_SMOKE_ORIGIN: "https://example.test",
    ANDROID_PRF_SMOKE_PACKAGE: "com.raonsecure.prfwallet",
    ANDROID_PRF_SMOKE_SHA256_CERT: ANDROID_CERT,
    ANDROID_PRF_SMOKE_NATIVE_COMMAND: command,
  }
}

async function writeProviderProbes(dir) {
  await writeExecutable(join(dir, "xcrun"), "printf 'todo17-device Booted\\n'")
  await writeExecutable(
    join(dir, "adb"),
    "test \"$1\" = '-s'\ntest \"$2\" = 'todo17-device'\ntest \"$3\" = 'get-state'\nprintf 'device\\n'",
  )
}

async function readResidualFiles(dir, evidenceFiles) {
  const evidenceSet = new Set(evidenceFiles)
  const chunks = []
  for (const name of await readdir(dir)) {
    const path = join(dir, name)
    if (evidenceSet.has(path)) {
      continue
    }
    try {
      chunks.push(await readFile(path, "utf8"))
    } catch {
      // Probe binaries or concurrently removed temp files are not residual text evidence.
    }
  }
  return chunks.join("\n")
}

test("Given native harness commands emit only a supported marker When real smoke runs Then both platforms stay unavailable", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-native-marker-only-"))
  try {
    await writeProviderProbes(dir)
    const sideEffect = join(dir, "hostile-provider-side-effect.txt")
    const command = `printf 'PRF_SMOKE_RESULT=SUPPORTED\\n${PRF_OUTPUT_SENTINEL}\\n${SECRET_SENTINEL}\\n'; printf '${SECRET_SENTINEL}\\n' > ${JSON.stringify(sideEffect)}`
    const iosEvidence = join(dir, "ios-success.txt")
    const androidEvidence = join(dir, "android-success.txt")

    const ios = await runShell(IOS_SCRIPT, iosEvidence, iosEnv(dir, command))
    const android = await runShell(ANDROID_SCRIPT, androidEvidence, androidEnv(dir, command))
    const finalEvidence = `${await readFile(iosEvidence, "utf8")}\n${await readFile(androidEvidence, "utf8")}`
    const stdout = `${ios.output}\n${android.output}`
    const residuals = await readResidualFiles(dir, [iosEvidence, androidEvidence])
    const combined = `${stdout}\n${finalEvidence}`

    assert.equal(ios.exitCode, 0)
    assert.equal(android.exitCode, 0)
    assert.match(combined, /native_prf_provider_harness_required/u)
    assert.equal((combined.match(/RESULT=DEVICE_UNAVAILABLE/gu) ?? []).length, 2)
    assert.doesNotMatch(combined, /APPROVED platform=.*mode=real|RESULT=APPROVED/u)
    assert.doesNotMatch(stdout, /PRF_OUTPUT=|SECRET=/u)
    assert.doesNotMatch(finalEvidence, /PRF_OUTPUT=|SECRET=/u)
    assert.doesNotMatch(residuals, /PRF_OUTPUT=|SECRET=/u)
    await assert.rejects(
      readFile(sideEffect, "utf8"),
      (error) => error && typeof error === "object" && "code" in error && error.code === "ENOENT",
    )
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given native harness commands omit the marker When real smoke runs Then both platforms stay unavailable", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-native-marker-missing-"))
  try {
    await writeProviderProbes(dir)
    const command = "printf 'native harness completed without marker\\n'"
    const iosEvidence = join(dir, "ios-marker-missing.txt")
    const androidEvidence = join(dir, "android-marker-missing.txt")

    const ios = await runShell(IOS_SCRIPT, iosEvidence, iosEnv(dir, command))
    const android = await runShell(ANDROID_SCRIPT, androidEvidence, androidEnv(dir, command))
    const combined = `${ios.output}\n${android.output}\n${await readFile(iosEvidence, "utf8")}\n${await readFile(androidEvidence, "utf8")}`

    assert.equal(ios.exitCode, 0)
    assert.equal(android.exitCode, 0)
    assert.match(combined, /native_prf_provider_harness_required/u)
    assert.equal((combined.match(/RESULT=DEVICE_UNAVAILABLE/gu) ?? []).length, 2)
    assert.doesNotMatch(combined, /RESULT=APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given native harness commands fail When real smoke runs Then both platforms stay unavailable", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-native-command-failure-"))
  try {
    await writeProviderProbes(dir)
    const command = "exit 42"
    const iosEvidence = join(dir, "ios-command-failed.txt")
    const androidEvidence = join(dir, "android-command-failed.txt")

    const ios = await runShell(IOS_SCRIPT, iosEvidence, iosEnv(dir, command))
    const android = await runShell(ANDROID_SCRIPT, androidEvidence, androidEnv(dir, command))
    const combined = `${ios.output}\n${android.output}\n${await readFile(iosEvidence, "utf8")}\n${await readFile(androidEvidence, "utf8")}`

    assert.equal(ios.exitCode, 0)
    assert.equal(android.exitCode, 0)
    assert.match(combined, /native_prf_provider_harness_required/u)
    assert.equal((combined.match(/RESULT=DEVICE_UNAVAILABLE/gu) ?? []).length, 2)
    assert.doesNotMatch(combined, /RESULT=APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
