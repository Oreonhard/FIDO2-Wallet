import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"
import { readContract } from "../final-review-contract.mjs"
import {
  BOUNDED_LIVE_WALLET_FILES,
  collectMaterial,
  decodedLength,
  installLiveWalletSupportedSeam,
  pureLoc,
  readJson,
  runNode,
  runShellScript,
} from "./helpers/live-wallet-api-material.mjs"

const execFileAsync = promisify(execFile)
const LIVE_SCRIPT = "scripts/qa/live-wallet-api.sh"
const HELPER = "scripts/qa/lib/live-wallet-lifecycle-payloads.mjs"
process.env.NODE_OPTIONS = "--experimental-strip-types"

const runLiveScript = (args, env = {}) => runShellScript(LIVE_SCRIPT, args, env, 10_000)

test("Given help flag When live wallet API runs Then usage exits cleanly", async () => {
  const result = await runLiveScript(["--help"])

  assert.equal(result.exitCode, 0)
  assert.match(result.output, /live-wallet-api\.sh/u)
  assert.match(result.output, /full-happy\|revoked-credential/u)
  assert.match(result.output, /create-unlock\|unlock-options-no-blob/u)
})

test("Given malformed arguments When live wallet API runs Then it rejects them", async () => {
  const cases = [
    [],
    ["--case", "unknown", "--port", "43187", "--evidence", "/tmp/x"],
    ["--case", "create-unlock", "--port", "abc", "--evidence", "/tmp/x"],
    ["--case", "create-unlock", "--port", "43187"],
  ]

  for (const args of cases) {
    const result = await runLiveScript(args)

    assert.equal(result.exitCode, 2)
    assert.match(result.output, /ERROR|Usage/u)
    assert.doesNotMatch(result.output, /APPROVED/u)
  }
})

test("Given unavailable container runtime When live wallet API setup starts Then it records an intentional failure", async () => {
  const dir = await mkdtemp(join(tmpdir(), "live-wallet-api-unavailable-"))
  try {
    const evidencePath = join(dir, "evidence.txt")
    const result = await runLiveScript(
      ["--case", "create-unlock", "--port", "43187", "--evidence", evidencePath],
      { QA_CONTAINER_RUNTIME: "unavailable" },
    )
    const evidence = await readFile(evidencePath, "utf8")

    assert.notEqual(result.exitCode, 0)
    assert.notEqual(result.exitCode, 127)
    assert.match(result.output, /CONTAINER_RUNTIME_UNAVAILABLE/u)
    assert.match(evidence, /CONTAINER_RUNTIME_UNAVAILABLE/u)
    assert.match(evidence, /RESULT=REJECTED|RESULT=FAIL/u)
    assert.match(evidence, /cleanup_temp=/u)
    assert.match(evidence, /cleanup_port_43187=empty/u)
    assert.match(evidence, /HTTP_TOTAL=/u)
    assert.doesNotMatch(`${result.output}\n${evidence}`, /APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given supported live wallet seam When script succeeds Then emitted evidence satisfies strict PASS contract", async () => {
  const dir = await mkdtemp(join(tmpdir(), "live-wallet-api-supported-"))
  try {
    const bin = join(dir, "bin")
    const evidence = join(dir, "evidence.txt")
    const pnpm = await execFileAsync("bash", ["-lc", "command -v pnpm"])
    await mkdir(bin, { recursive: true })
    const result = await runLiveScript(
      ["--case", "create-unlock", "--port", "43188", "--evidence", evidence],
      await installLiveWalletSupportedSeam(bin, pnpm.stdout.trim()),
    )
    const contract = await readContract(evidence)
    const emitted = await readFile(evidence, "utf8")

    assert.equal(result.exitCode, 0, result.output)
    assert.match(result.output, /APPROVED case=create-unlock/u)
    assert.equal(contract.result, "PASS")
    assert.match(emitted, /^RESULT=PASS$/mu)
    assert.doesNotMatch(emitted, /^RESULT=APPROVED$/mu)
    assert.match(emitted, /ASSERT_OK unlock_verify_selected_blob_and_wrapping_returned/u)
    assert.match(emitted, /HTTP_TOTAL=/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given live assertion helper When sign count 2 is requested Then authenticatorData encodes counter 2", async () => {
  const dir = await mkdtemp(join(tmpdir(), "live-wallet-api-test-"))
  try {
    const statePath = join(dir, "state.json")
    const outputPath = join(dir, "assertion.json")
    await writeFile(
      statePath,
      `${JSON.stringify({
        credentialId: "ZGV0ZXJtaW5pc3RpYy1jcmVkLTE",
        privateJwk: {
          kty: "EC",
          x: "BVZ94QvLcaLyyrWTvrf_YPQT2lrvYfi17j_wo65Ku4E",
          y: "cyW6ur0XQzaSzyI0KMYj8rk2xNVXbDWHaQf5Opf61f4",
          crv: "P-256",
          d: "Pinri73UODLdF84BpXGuqCs0wgB0C9yRTyaBzCvgnOs",
        },
      })}\n`,
    )

    await execFileAsync("node", [
      "scripts/qa/lib/live-wallet-payloads.mjs",
      "assertion",
      statePath,
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "cred_test",
      outputPath,
      "2",
    ])
    const payload = JSON.parse(await readFile(outputPath, "utf8"))
    const authenticatorData = Buffer.from(
      payload.assertionResponse.response.authenticatorData,
      "base64url",
    )

    assert.equal(authenticatorData.readUInt32BE(33), 2)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given one-byte lifecycle placeholder When material guard runs Then it rejects before HTTP", async () => {
  const dir = await mkdtemp(join(tmpdir(), "live-wallet-api-placeholder-"))
  try {
    const body = join(dir, "placeholder.json")
    const ledger = join(dir, "ledger.json")
    await writeFile(
      body,
      `${JSON.stringify({
        wrappedDEK: "AA",
        wrappedDEKNonce: "AAAAAAAAAAAAAAAA",
        wrappedDEKAad: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      })}\n`,
    )

    const result = await runNode([HELPER, "assert-material", "placeholder_fixture", body, ledger])

    assert.notEqual(result.exitCode, 0)
    assert.match(result.output, /placeholder_fixture\.wrappedDEK/u)
    assert.match(result.output, /decoded_length=1/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given lifecycle payload helpers When opaque material is generated Then it has realistic fixed lengths and fresh values", async () => {
  const dir = await mkdtemp(join(tmpdir(), "live-wallet-api-material-"))
  try {
    const recoveryOne = join(dir, "recovery-1.json")
    const recoveryTwo = join(dir, "recovery-2.json")
    const options = join(dir, "rotation-options.json")
    const rotation = join(dir, "rotation-complete.json")
    const joinResponse = join(dir, "join-response.json")
    const transfer = join(dir, "pairing-transfer.json")

    await execFileAsync("node", [HELPER, "recovery-wrapping", "wallet_live_test", recoveryOne])
    await execFileAsync("node", [HELPER, "recovery-wrapping", "wallet_live_test", recoveryTwo])
    const recovery = await readJson(recoveryOne)
    await writeFile(
      options,
      `${JSON.stringify({
        currentWalletVersion: 1,
        walletId: "wallet_live_test",
        activeCredentials: [{ id: "credential_primary" }],
        recoveryWrappings: [recovery],
      })}\n`,
    )
    await writeFile(
      joinResponse,
      `${JSON.stringify({
        preRegistrationTranscript: {
          sessionId: "pairing_session_test",
          walletId: "wallet_live_test",
          walletVersion: 1,
          credentialId: "credential_primary",
        },
        preRegistrationTranscriptHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      })}\n`,
    )
    await execFileAsync("node", [HELPER, "rotation-complete", options, rotation])
    await execFileAsync("node", [
      HELPER,
      "pairing-dek-transfer",
      joinResponse,
      "credential_target",
      transfer,
    ])

    const payloads = [
      await readJson(recoveryOne),
      await readJson(recoveryTwo),
      await readJson(rotation),
      await readJson(transfer),
    ]
    const expectedLengths = new Map([
      ["encryptedWalletBlob", 96],
      ["encryptedBlobNonce", 12],
      ["encryptedBlobAad", 32],
      ["wrappedDEK", 48],
      ["wrappedDEKNonce", 12],
      ["wrappedDEKAad", 32],
      ["kdfSalt", 32],
      ["encryptedDekPayload", 48],
      ["encryptedDekPayloadNonce", 12],
      ["encryptedDekPayloadAad", 32],
      ["encryptedDekPayloadHash", 32],
    ])

    for (const payload of payloads) {
      for (const [path, value] of collectMaterial(payload)) {
        const key = path.split(".").at(-1)
        if (!expectedLengths.has(key)) continue
        assert.equal(decodedLength(value), expectedLengths.get(key), `${path} decoded length`)
      }
    }

    const recoveryAgain = await readJson(recoveryTwo)
    const rotated = await readJson(rotation)
    const transferred = await readJson(transfer)
    const lifecycleCiphertexts = [
      recovery.wrappedDEK,
      recoveryAgain.wrappedDEK,
      rotated.encryptedWalletBlob,
      rotated.activeKeyWrappings[0].wrappedDEK,
      transferred.encryptedDekPayload,
    ]
    assert.equal(new Set(lifecycleCiphertexts).size, lifecycleCiphertexts.length)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given live wallet shell entrypoints When pure LOC is measured Then entry and sourced helpers stay bounded", async () => {
  for (const file of BOUNDED_LIVE_WALLET_FILES) {
    const source = await readFile(file, "utf8")
    assert.ok(pureLoc(source) <= 250, `${file} exceeds 250 pure LOC`)
  }
})
