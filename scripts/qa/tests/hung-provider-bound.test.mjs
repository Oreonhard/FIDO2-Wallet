import assert from "node:assert/strict"
import { execFileSync, spawn } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

const IOS_SCRIPT = "scripts/qa/ios-prf-smoke.sh"
const ANDROID_SCRIPT = "scripts/qa/android-prf-smoke.sh"
const EXTERNAL_TIMEOUT_MS = 20_000
const EXPECTED_BOUND_MS = 18_000

function iosEnv(dir) {
  return {
    PATH: `${dir}:${process.env.PATH}`,
    TODO17_PROVIDER_LOG: join(dir, "ios-provider.log"),
    IOS_PRF_SMOKE_DEVICE_ID: "todo17-device",
    IOS_PRF_SMOKE_RP_ID: "example.test",
    IOS_PRF_SMOKE_ORIGIN: "https://example.test",
    IOS_PRF_SMOKE_ASSOCIATED_DOMAIN: "webcredentials:example.test",
  }
}

function androidEnv(dir) {
  return {
    PATH: `${dir}:${process.env.PATH}`,
    TODO17_PROVIDER_LOG: join(dir, "android-provider.log"),
    ANDROID_PRF_SMOKE_SERIAL: "todo17-device",
    ANDROID_PRF_SMOKE_RP_ID: "example.test",
    ANDROID_PRF_SMOKE_ORIGIN: "https://example.test",
    ANDROID_PRF_SMOKE_PACKAGE: "com.raonsecure.prfwallet",
    ANDROID_PRF_SMOKE_SHA256_CERT:
      "D4:52:31:0B:98:4E:B2:65:68:9B:3E:49:E0:35:C5:32:0B:13:0A:72:78:0D:03:D4:6D:1E:10:70:41:02:8A:5D",
  }
}

async function writeProvider(binDir, name, body) {
  const provider = join(binDir, name)
  await writeFile(provider, `#!/usr/bin/env bash\n${body}\n`, { mode: 0o755 })
}

async function writeIgnoringTermProvider(binDir, name) {
  await writeProvider(
    binDir,
    name,
    `printf 'provider=${name} pid=%s ppid=%s args=%s\\n' "$$" "$PPID" "$*" >> "$TODO17_PROVIDER_LOG"
trap '' TERM
printf 'provider=${name} term_disposition=ignored\\n' >> "$TODO17_PROVIDER_LOG"
while :; do sleep 1; done`,
  )
}

async function writeWrapperChildProvider(binDir, name) {
  await writeProvider(
    binDir,
    name,
    `printf 'provider=${name} wrapper_pid=%s ppid=%s\\n' "$$" "$PPID" >> "$TODO17_PROVIDER_LOG"
( trap '' TERM; printf 'provider=${name} child_pid=%s ppid=%s\\n' "$$" "$PPID" >> "$TODO17_PROVIDER_LOG"; while :; do sleep 1; done ) &
printf 'provider=${name} child_started=%s\\n' "$!" >> "$TODO17_PROVIDER_LOG"
exit 0`,
  )
}

function pgrepTempProcesses(binDir) {
  try {
    return execFileSync("pgrep", ["-fl", binDir], { encoding: "utf8" }).trim()
  } catch {
    return ""
  }
}

function killTempProcesses(binDir) {
  try {
    const pids = execFileSync("pgrep", ["-f", binDir], { encoding: "utf8" })
      .trim()
      .split(/\s+/u)
      .filter(Boolean)
    for (const pid of pids) {
      try {
        process.kill(Number(pid), "SIGKILL")
      } catch {
        // The process may have exited after pgrep listed it.
      }
    }
  } catch {
    // No temp processes remained.
  }
}

async function runSmokeWithProviderTimeout(script, args, env, binDir) {
  const startedAt = Date.now()
  const child = spawn("bash", [script, ...args], {
    detached: true,
    env: { ...process.env, ANDROID_HOME: "", ANDROID_SDK_ROOT: "", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  })
  let stdout = ""
  let stderr = ""
  let timedOut = false
  let processesAfterTerm = ""

  child.stdout.setEncoding("utf8")
  child.stderr.setEncoding("utf8")
  child.stdout.on("data", (chunk) => {
    stdout += chunk
  })
  child.stderr.on("data", (chunk) => {
    stderr += chunk
  })

  const timer = setTimeout(() => {
    timedOut = true
    try {
      process.kill(-child.pid, "SIGTERM")
    } catch {
      // The process may have exited between the timer firing and the signal.
    }
    processesAfterTerm = pgrepTempProcesses(binDir)
    setTimeout(() => {
      try {
        process.kill(-child.pid, "SIGKILL")
      } catch {
        // Cleanup is best-effort after the assertion captures the timeout.
      }
    }, 500).unref()
  }, EXTERNAL_TIMEOUT_MS)

  const { exitCode, signal } = await new Promise((resolve) => {
    child.on("close", (code, closeSignal) => {
      clearTimeout(timer)
      resolve({ exitCode: code, signal: closeSignal })
    })
  })

  return {
    elapsedMs: Date.now() - startedAt,
    exitCode,
    output: `${stdout}${stderr}`,
    processesAfterTerm,
    signal,
    timedOut,
  }
}

async function runBothSmokeScripts(dir) {
  const iosEvidence = join(dir, "ios-evidence.txt")
  const androidEvidence = join(dir, "android-evidence.txt")
  const [ios, android] = await Promise.all([
    runSmokeWithProviderTimeout(
      IOS_SCRIPT,
      ["--real", "--evidence", iosEvidence],
      iosEnv(dir),
      dir,
    ),
    runSmokeWithProviderTimeout(
      ANDROID_SCRIPT,
      ["--real", "--evidence", androidEvidence],
      androidEnv(dir),
      dir,
    ),
  ])
  return {
    android,
    androidEvidence: await readFile(androidEvidence, "utf8").catch(() => ""),
    ios,
    iosEvidence: await readFile(iosEvidence, "utf8").catch(() => ""),
  }
}

function assertBoundedUnavailable(result, dir) {
  const diagnostic = JSON.stringify(result, null, 2)
  assert.equal(result.ios.timedOut, false, diagnostic)
  assert.equal(result.android.timedOut, false, diagnostic)
  assert.ok(result.ios.elapsedMs < EXPECTED_BOUND_MS, diagnostic)
  assert.ok(result.android.elapsedMs < EXPECTED_BOUND_MS, diagnostic)
  assert.match(`${result.ios.output}\n${result.iosEvidence}`, /DEVICE_UNAVAILABLE/u)
  assert.match(`${result.android.output}\n${result.androidEvidence}`, /DEVICE_UNAVAILABLE/u)
  assert.doesNotMatch(
    `${result.ios.output}\n${result.android.output}\n${result.iosEvidence}\n${result.androidEvidence}`,
    /APPROVED/u,
  )
  assert.equal(pgrepTempProcesses(dir), "")
}

test("Given providers ignore SIGTERM When real smoke probes run Then they stay bounded", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-hung-provider-"))
  try {
    await writeIgnoringTermProvider(dir, "xcrun")
    await writeIgnoringTermProvider(dir, "adb")

    assertBoundedUnavailable(await runBothSmokeScripts(dir), dir)
  } finally {
    killTempProcesses(dir)
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given provider wrappers leave children When probes finish Then children are cleaned up", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-wrapper-provider-"))
  try {
    await writeWrapperChildProvider(dir, "xcrun")
    await writeWrapperChildProvider(dir, "adb")

    assertBoundedUnavailable(await runBothSmokeScripts(dir), dir)
  } finally {
    killTempProcesses(dir)
    await rm(dir, { recursive: true, force: true })
  }
})
