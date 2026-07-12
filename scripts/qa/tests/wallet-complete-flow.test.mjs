import assert from "node:assert/strict"
import { execFile, spawn } from "node:child_process"
import { mkdir, readFile, rm } from "node:fs/promises"
import { join } from "node:path"
import { test } from "node:test"
import {
  tempCompleteDir,
  writeCompleteRuntime,
  writeIdleCompleteServer,
  writeWalletCompleteMockServer,
} from "./helpers/wallet-complete-fixtures.mjs"
import {
  COMPLETE_SCRIPT,
  runCompleteScript,
  waitForCompleteExit,
  waitForFile,
} from "./helpers/wallet-complete-process.mjs"

test("Given help flag When wallet complete flow runs Then usage exits cleanly", async () => {
  const result = await runCompleteScript(["--help"])

  assert.equal(result.exitCode, 0)
  assert.match(result.output, /Usage: \.\/scripts\/qa\/wallet-complete-flow\.sh/u)
  assert.match(result.output, /--case happy/u)
  assert.match(result.output, /--case forbidden-secret/u)
})

test("Given malformed arguments When wallet complete flow runs Then it rejects them", async () => {
  const cases = [
    [],
    ["--case", "unknown", "--port", "43187", "--evidence", "/tmp/x"],
    ["--case", "happy", "--port", "abc", "--evidence", "/tmp/x"],
    ["--case", "forbidden-secret", "--port", "43187", "--evidence", "/tmp/x"],
  ]

  for (const args of cases) {
    const result = await runCompleteScript(args)

    assert.equal(result.exitCode, 2)
    assert.match(result.output, /ERROR|Usage/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  }
})

test("Given server PRF input When complete payload is generated Then wrapping binds that input", async () => {
  const dir = await tempCompleteDir()
  try {
    const output = join(dir, "complete.json")
    const prfInput = "yNHKq8K-LIn_ekVRWF90ogtFSXJs5lpaVEbKCZEDBBM"
    const walletId = "wallet_LxsYRd2aepPNOCzy7xx56-q2"
    const credentialId = "cred_u5xitgt7eralumI_LQ-WYf11"

    await new Promise((resolve, reject) => {
      execFile(
        "node",
        [
          "scripts/qa/lib/wallet-complete-payloads.mjs",
          "complete",
          walletId,
          credentialId,
          output,
          "",
          prfInput,
        ],
        (error) => (error === null ? resolve() : reject(error)),
      )
    })
    const body = JSON.parse(await readFile(output, "utf8"))

    assert.equal(body.keyWrapping.prfInput, prfInput)
    assert.equal(
      body.keyWrapping.kdfInfo,
      `wallet-kek:v1wallet.example.testuser_todo8${walletId}${credentialId}1`,
    )
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given exact plan happy command When mock endpoints exist Then full HTTP flow is approved", async () => {
  const dir = await tempCompleteDir()
  try {
    const bin = join(dir, "bin")
    const log = join(dir, "runtime.log")
    const serverScript = join(dir, "server.mjs")
    const evidence = join(dir, "happy.md")
    await writeCompleteRuntime(bin, log)
    await writeWalletCompleteMockServer(serverScript, "happy")

    const result = await runCompleteScript(
      ["--case", "happy", "--port", "43287", "--evidence", evidence],
      {
        env: {
          PATH: `${bin}:${process.env.PATH ?? ""}`,
          QA_MOCK_DB_STATE: "happy",
          QA_WALLET_COMPLETE_SERVER_SCRIPT: serverScript,
          QA_WALLET_COMPLETE_SKIP_MIGRATIONS: "1",
        },
        timeout: 15_000,
      },
    )
    const text = await readFile(evidence, "utf8")

    assert.equal(result.exitCode, 0)
    assert.match(result.output, /APPROVED case=happy/u)
    assert.match(text, /http_prf_self_test_options_status=200/u)
    assert.match(text, /http_prf_self_test_verify_status=200/u)
    assert.match(text, /http_wallet_complete_status=200/u)
    assert.match(text, /ASSERT_OK db_wallet_active_version1/u)
    assert.match(text, /ASSERT_OK db_encrypted_wallet_blob_stored/u)
    assert.match(text, /ASSERT_OK db_active_key_wrapping_count=1/u)
    assert.match(text, /ASSERT_OK db_key_wrapping_material_stored/u)
    assert.doesNotMatch(text, /secret-bearer/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given exact forbidden command When walletDEK and prfOutput are sent Then both are rejected", async () => {
  const dir = await tempCompleteDir()
  try {
    const bin = join(dir, "bin")
    const log = join(dir, "runtime.log")
    const serverScript = join(dir, "server.mjs")
    const evidence = join(dir, "forbidden.md")
    await writeCompleteRuntime(bin, log)
    await writeWalletCompleteMockServer(serverScript, "happy")

    const result = await runCompleteScript(
      [
        "--case",
        "forbidden-secret",
        "--forbidden",
        "walletDEK",
        "--forbidden",
        "prfOutput",
        "--port",
        "43288",
        "--evidence",
        evidence,
      ],
      {
        env: {
          PATH: `${bin}:${process.env.PATH ?? ""}`,
          QA_MOCK_DB_STATE: "forbidden",
          QA_WALLET_COMPLETE_SERVER_SCRIPT: serverScript,
          QA_WALLET_COMPLETE_SKIP_MIGRATIONS: "1",
        },
        timeout: 15_000,
      },
    )
    const text = await readFile(evidence, "utf8")

    assert.equal(result.exitCode, 0)
    assert.match(text, /ASSERT_OK forbidden_walletDEK_status=400/u)
    assert.match(text, /ASSERT_OK forbidden_prfOutput_status=400/u)
    assert.match(text, /\[REDACTED:forbidden-secret\]/u)
    assert.doesNotMatch(text, /RAW_FORBIDDEN_SENTINEL/u)
    assert.match(text, /ASSERT_OK db_wallet_initializing_version1/u)
    assert.match(text, /ASSERT_OK db_encrypted_wallet_blob_absent/u)
    assert.match(text, /ASSERT_OK db_active_key_wrapping_count=0/u)
    assert.match(text, /ASSERT_OK db_forbidden_secret_not_stored/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given registration succeeds but Todo8 routes are absent When happy flow runs Then pending is explicit", async () => {
  const dir = await tempCompleteDir()
  try {
    const bin = join(dir, "bin")
    const log = join(dir, "runtime.log")
    const serverScript = join(dir, "server.mjs")
    const evidence = join(dir, "pending.md")
    await writeCompleteRuntime(bin, log)
    await writeWalletCompleteMockServer(serverScript, "pending")

    const result = await runCompleteScript(
      ["--case", "happy", "--port", "43289", "--evidence", evidence],
      {
        env: {
          PATH: `${bin}:${process.env.PATH ?? ""}`,
          QA_WALLET_COMPLETE_SERVER_SCRIPT: serverScript,
          QA_WALLET_COMPLETE_SKIP_MIGRATIONS: "1",
        },
        timeout: 15_000,
      },
    )
    const text = await readFile(evidence, "utf8")

    assert.equal(result.exitCode, 1)
    assert.match(text, /RESULT=PENDING_ENDPOINT/u)
    assert.match(text, /PENDING_ENDPOINT prf_self_test_options status=404/u)
    assert.doesNotMatch(text, /APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given resources have started When SIGTERM arrives Then wallet complete cleanup runs", async () => {
  const dir = await tempCompleteDir()
  const bin = join(dir, "bin")
  const log = join(dir, "runtime.log")
  const serverScript = join(dir, "server.mjs")
  const evidence = join(dir, "signal.md")
  await mkdir(bin)
  await writeCompleteRuntime(bin, log)
  await writeIdleCompleteServer(serverScript)

  const child = spawn(
    "bash",
    [COMPLETE_SCRIPT, "--case", "happy", "--port", "43290", "--evidence", evidence],
    {
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH ?? ""}`,
        QA_WALLET_COMPLETE_SERVER_SCRIPT: serverScript,
        QA_WALLET_COMPLETE_SKIP_MIGRATIONS: "1",
      },
    },
  )
  try {
    await waitForFile(log, /docker run/u)
    await waitForFile(evidence, /server_pid=/u)
    child.kill("SIGTERM")
    const exitCode = await waitForCompleteExit(child)
    const runtimeLog = await readFile(log, "utf8")
    const evidenceText = await readFile(evidence, "utf8")

    assert.notEqual(exitCode, 0)
    assert.match(runtimeLog, /docker rm -f/u)
    assert.match(runtimeLog, /docker volume rm/u)
    assert.match(evidenceText, /INTERRUPTED signal_cleanup=started/u)
    assert.match(evidenceText, /cleanup_container=todo8-wallet-complete-/u)
    assert.match(evidenceText, /cleanup_temp=.*wallet-complete-flow/u)
  } finally {
    child.kill("SIGKILL")
    await rm(dir, { recursive: true, force: true })
  }
})
