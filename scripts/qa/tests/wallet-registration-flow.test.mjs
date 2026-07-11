import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { mkdir, readFile, rm } from "node:fs/promises"
import { join } from "node:path"
import { test } from "node:test"
import {
  makeForbiddenFixture,
  tempDir,
  writeFakeRuntime,
  writeIdleServer,
  writeZeroAssertionServer,
} from "./helpers/wallet-registration-fixtures.mjs"
import {
  runScript,
  SCRIPT,
  waitForExit,
  waitForFileMatch,
} from "./helpers/wallet-registration-process.mjs"

test("Given help flag When wallet registration flow runs Then usage exits cleanly", async () => {
  const result = await runScript(["--help"])

  assert.equal(result.exitCode, 0)
  assert.match(result.output, /Usage: \.\/scripts\/qa\/wallet-registration-flow\.sh/u)
  assert.match(result.output, /--case init-happy/u)
  assert.doesNotMatch(result.output, /APPROVED/u)
})

test("Given malformed arguments When wallet registration flow runs Then it rejects them", async () => {
  const cases = [
    [],
    ["--case", "unknown", "--port", "43187", "--evidence", "/tmp/x"],
    [
      "--case",
      "init-happy",
      "--port",
      "abc",
      "--user",
      "test-user-1",
      "--device",
      "d",
      "--evidence",
      "/tmp/x",
    ],
    [
      "--case",
      "forbidden-prf-cross-user",
      "--port",
      "43187",
      "--user-a",
      "a",
      "--user-b",
      "b",
      "--evidence",
      "/tmp/x",
    ],
  ]

  for (const args of cases) {
    const result = await runScript(args)

    assert.equal(result.exitCode, 2)
    assert.match(result.output, /ERROR|Usage/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  }
})

test("Given exact plan init args When runtime is absent Then arguments are accepted before preflight fails", async () => {
  const dir = await tempDir()
  try {
    const evidence = join(dir, "init.txt")
    const result = await runScript(
      [
        "--case",
        "init-happy",
        "--port",
        "43187",
        "--user",
        "test-user-1",
        "--device",
        "iPhone 16 Pro",
        "--evidence",
        evidence,
      ],
      { env: { QA_CONTAINER_RUNTIME: "unavailable" } },
    )

    assert.equal(result.exitCode, 1)
    assert.match(result.output, /CONTAINER_RUNTIME_UNAVAILABLE/u)
    assert.doesNotMatch(result.output, /INVALID_ARGUMENT/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given forbidden fixture When preflight fails Then evidence redacts raw secret values", async () => {
  const dir = await tempDir()
  try {
    const fixture = await makeForbiddenFixture(dir)
    const evidence = join(dir, "negative.txt")
    const result = await runScript(
      [
        "--case",
        "forbidden-prf-cross-user",
        "--port",
        "43187",
        "--user-a",
        "test-user-1",
        "--user-b",
        "test-user-2",
        "--forbidden-fixture",
        fixture,
        "--evidence",
        evidence,
      ],
      { env: { QA_CONTAINER_RUNTIME: "unavailable" } },
    )
    const evidenceText = await readFile(evidence, "utf8")

    assert.equal(result.exitCode, 1)
    assert.match(evidenceText, /\[REDACTED:forbidden-secret\]/u)
    assert.doesNotMatch(evidenceText, /RAW_FORBIDDEN_SENTINEL/u)
    assert.doesNotMatch(result.output, /RAW_FORBIDDEN_SENTINEL/u)
    assert.doesNotMatch(evidenceText, /APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given resources have started When SIGTERM arrives Then cleanup removes server container volume temp and port", async () => {
  const dir = await tempDir()
  const bin = join(dir, "bin")
  const log = join(dir, "runtime.log")
  const serverScript = join(dir, "server.mjs")
  const evidence = join(dir, "signal.txt")
  await mkdir(bin)
  await writeFakeRuntime(bin, log)
  await writeIdleServer(serverScript)

  const child = spawn(
    "bash",
    [
      SCRIPT,
      "--case",
      "init-happy",
      "--port",
      "43187",
      "--user",
      "test-user-1",
      "--device",
      "iPhone 16 Pro",
      "--evidence",
      evidence,
    ],
    {
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH ?? ""}`,
        QA_WALLET_REGISTRATION_SERVER_SCRIPT: serverScript,
        QA_WALLET_REGISTRATION_SKIP_MIGRATIONS: "1",
      },
    },
  )
  try {
    await waitForFileMatch(log, /docker run/u)
    await waitForFileMatch(evidence, /server_pid=/u)
    child.kill("SIGTERM")
    const exitCode = await waitForExit(child)
    const runtimeLog = await readFile(log, "utf8")
    const evidenceText = await readFile(evidence, "utf8")

    assert.notEqual(exitCode, 0)
    assert.match(runtimeLog, /docker rm -f/u)
    assert.match(runtimeLog, /docker volume rm/u)
    assert.match(evidenceText, /INTERRUPTED signal_cleanup=started/u)
    assert.match(evidenceText, /cleanup_server_pid=/u)
    assert.match(evidenceText, /cleanup_container=todo7-wallet-registration-/u)
    assert.match(evidenceText, /cleanup_volume=todo7-wallet-registration-/u)
    assert.match(evidenceText, /cleanup_temp=.*wallet-registration-flow/u)
    assert.match(
      evidenceText,
      /HTTP_TOTAL=0 HTTP_200=0 HTTP_201=0 HTTP_400=0 HTTP_403=0 HTTP_404=0/u,
    )
  } finally {
    child.kill("SIGKILL")
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given live HTTP calls make zero contract assertions When flow ends Then it fails without approval", async () => {
  const dir = await tempDir()
  const bin = join(dir, "bin")
  const log = join(dir, "runtime.log")
  const serverScript = join(dir, "server.mjs")
  const evidence = join(dir, "zero.txt")
  const port = "43217"
  await mkdir(bin)
  await writeFakeRuntime(bin, log)
  await writeZeroAssertionServer(serverScript)
  try {
    const result = await runScript(
      [
        "--case",
        "init-happy",
        "--port",
        port,
        "--user",
        "test-user-1",
        "--device",
        "iPhone 16 Pro",
        "--evidence",
        evidence,
      ],
      {
        env: {
          PATH: `${bin}:${process.env.PATH ?? ""}`,
          QA_WALLET_REGISTRATION_SERVER_SCRIPT: serverScript,
          QA_WALLET_REGISTRATION_SKIP_MIGRATIONS: "1",
        },
        timeout: 15_000,
      },
    )
    const evidenceText = await readFile(evidence, "utf8")

    assert.equal(result.exitCode, 1)
    assert.match(evidenceText, /ASSERTION_COUNT_ZERO/u)
    assert.match(
      evidenceText,
      /HTTP_TOTAL=2 HTTP_200=0 HTTP_201=1 HTTP_400=0 HTTP_403=0 HTTP_404=1/u,
    )
    assert.doesNotMatch(evidenceText, /secret-bearer/u)
    assert.doesNotMatch(evidenceText, /APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
