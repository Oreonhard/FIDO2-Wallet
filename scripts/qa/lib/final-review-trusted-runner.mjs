import { execFile } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import path from "node:path"
import process from "node:process"
import { promisify } from "node:util"
import { ReviewError, sha256 } from "../final-review-contract.mjs"

const execFileAsync = promisify(execFile)
const ROOT = process.cwd()
const DEFAULT_TIMEOUT_MS = 30_000
const LIVE_TIMEOUT_MS = 180_000
const MAX_BUFFER = 20 * 1024 * 1024

const TASK17_ARTIFACTS = [
  "task-17-assert-domain-binding-prod.txt",
  "task-17-ios-fake.txt",
  "task-17-android-fake.txt",
  "task-17-ios-real.txt",
  "task-17-android-real.txt",
]

const TASK20_ARTIFACTS = [
  "phase-06-f1-task20-docs-check.log",
  "phase-06-f1-task20-direct-doc-claims.log",
  "phase-06-f1-task20-doc-claims-test.log",
]

function artifactPath(root, name) {
  return path.join(root, name)
}

async function run(command, args, options = {}) {
  try {
    const result = await execFileAsync(command, args, {
      cwd: ROOT,
      env: { ...process.env, ...options.env },
      maxBuffer: MAX_BUFFER,
      timeout: options.timeout ?? DEFAULT_TIMEOUT_MS,
    })
    return { stdout: result.stdout, stderr: result.stderr, exitCode: 0 }
  } catch (error) {
    if (error && typeof error === "object" && "stdout" in error && "stderr" in error) {
      return {
        stdout: String(error.stdout ?? ""),
        stderr: String(error.stderr ?? ""),
        exitCode: typeof error.code === "number" ? error.code : 1,
      }
    }
    throw error
  }
}

async function requireRun(command, args, options = {}) {
  const result = await run(command, args, options)
  if (result.exitCode !== 0) {
    throw new ReviewError("task_evidence_trusted_runner_failed", [
      [command, ...args].join(" "),
      result.stderr.slice(0, 500),
    ])
  }
  return result
}

async function freePort() {
  const server = createServer()
  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  const address = server.address()
  await new Promise((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  )
  if (address === null || typeof address === "string") {
    throw new ReviewError("task_evidence_trusted_runner_failed", ["free_port"])
  }
  return address.port
}

function stableLines(text, filters) {
  return text
    .replaceAll(ROOT, "<ROOT>")
    .split(/\r?\n/u)
    .map((line) => line.replace(/^started_at=.+$/u, "started_at=<TIME>"))
    .filter((line) => filters.some((filter) => filter.test(line)))
    .join("\n")
}

async function task17FreshSignature(root) {
  const domain = await requireRun("node", ["scripts/qa/assert-domain-binding.mjs", "--prod"])
  await writeFile(artifactPath(root, TASK17_ARTIFACTS[0]), domain.stdout)

  const smokeRuns = [
    ["./scripts/qa/ios-prf-smoke.sh", "--fake", TASK17_ARTIFACTS[1], {}],
    ["./scripts/qa/android-prf-smoke.sh", "--fake", TASK17_ARTIFACTS[2], {}],
    [
      "./scripts/qa/ios-prf-smoke.sh",
      "--real",
      TASK17_ARTIFACTS[3],
      {
        IOS_PRF_SMOKE_DEVICE_ID: "",
        IOS_PRF_SMOKE_RP_ID: "",
        IOS_PRF_SMOKE_ORIGIN: "",
        IOS_PRF_SMOKE_ASSOCIATED_DOMAIN: "",
      },
    ],
    [
      "./scripts/qa/android-prf-smoke.sh",
      "--real",
      TASK17_ARTIFACTS[4],
      {
        ANDROID_PRF_SMOKE_SERIAL: "",
        ANDROID_PRF_SMOKE_RP_ID: "",
        ANDROID_PRF_SMOKE_ORIGIN: "",
        ANDROID_PRF_SMOKE_PACKAGE: "",
        ANDROID_PRF_SMOKE_SHA256_CERT: "",
      },
    ],
  ]
  for (const [command, mode, artifact, env] of smokeRuns) {
    await requireRun(command, [mode, "--evidence", artifactPath(root, artifact)], { env })
  }
  return task17Signature(root)
}

async function task17Signature(root) {
  const parts = []
  for (const name of TASK17_ARTIFACTS) {
    const text = await readFile(artifactPath(root, name), "utf8")
    parts.push(
      `${name}\n${stableLines(text, [
        /^DOMAIN_BINDING_APPROVED /u,
        /^production_host=/u,
        /^ios_app_id=/u,
        /^android_package=/u,
        /^android_cert=/u,
        /^# Todo17 /u,
        /^platform=/u,
        /^mode=/u,
        /^provider=/u,
        /^rp_id=/u,
        /^origin=/u,
        /^associated_domain=/u,
        /^package=/u,
        /^sha256_cert_fingerprint=/u,
        /^capability=/u,
        /^assertion=/u,
        /^missing_env=/u,
        /^DEVICE_UNAVAILABLE /u,
        /^RESULT=/u,
      ])}`,
    )
  }
  return parts.join("\n---\n")
}

function normalizeDocTestOutput(text) {
  return text
    .replaceAll(ROOT, "<ROOT>")
    .split(/\r?\n/u)
    .map((line) =>
      line
        .replace(/\(\d+(?:\.\d+)?ms\)/gu, "(<MS>)")
        .replace(/duration_ms \d+(?:\.\d+)?/u, "duration_ms <MS>"),
    )
    .filter((line) => /^(?:DOC_CLAIMS_OK|[✔▶ℹ])/u.test(line))
    .join("\n")
}

async function task20FreshSignature(root) {
  const docsCheck = await requireRun("pnpm", ["docs:check"])
  await writeFile(artifactPath(root, TASK20_ARTIFACTS[0]), `$ pnpm docs:check\n${docsCheck.stdout}`)
  const direct = await requireRun("node", ["scripts/qa/assert-doc-claims.mjs"])
  await writeFile(artifactPath(root, TASK20_ARTIFACTS[1]), direct.stdout)
  const tests = await requireRun("node", ["--test", "scripts/qa/tests/doc-claims.test.mjs"])
  await writeFile(artifactPath(root, TASK20_ARTIFACTS[2]), tests.stdout)
  return task20Signature(root)
}

async function task20Signature(root) {
  const parts = []
  for (const name of TASK20_ARTIFACTS) {
    const text = await readFile(artifactPath(root, name), "utf8")
    parts.push(`${name}\n${normalizeDocTestOutput(text)}`)
  }
  return parts.join("\n---\n")
}

function normalizeDynamicIds(value) {
  return value
    .replace(/wallet_[A-Za-z0-9_-]+/gu, "<WALLET>")
    .replace(/cred_[A-Za-z0-9_-]+/gu, "<CREDENTIAL>")
    .replace(/pair_[A-Za-z0-9_-]+/gu, "<PAIR>")
    .replace(/wrapping_[A-Za-z0-9_-]+/gu, "<WRAPPING>")
    .replace(/recovery_wrapping_[A-Za-z0-9_-]+/gu, "<RECOVERY_WRAPPING>")
    .replace(/sha256=[A-Za-z0-9_-]+/gu, "sha256=<HASH>")
    .replace(/live_db_material_rows_sha256=[a-f0-9]{64}/u, "live_db_material_rows_sha256=<HASH>")
    .replace(
      /live_db_projection_query_sha256=[a-f0-9]{64}/u,
      "live_db_projection_query_sha256=<HASH>",
    )
    .replace(/attempts=\d+/u, "attempts=<N>")
}

function projectionSummary(text) {
  const match = /LIVE_DB_ONLY_PROJECTION<<JSON\r?\n([\s\S]*?)\r?\nJSON/u.exec(text)
  if (match === null) return "projection=missing"
  try {
    const json = JSON.parse(match[1])
    const wallet = json.wallet ?? {}
    const wrapping = json.key_wrapping ?? {}
    return [
      "projection=present",
      `schema_version=${json.schema_version ?? ""}`,
      `projection_source=${json.projection_source ?? ""}`,
      `rp_id=${wallet.rp_id ?? ""}`,
      `wallet_version=${wallet.wallet_version ?? ""}`,
      `blob_version=${wallet.blob_version ?? ""}`,
      `aead_alg=${wallet.aead_alg ?? ""}`,
      `kdf_alg=${wrapping.kdf_alg ?? ""}`,
      `wrapping_alg=${wrapping.wrapping_alg ?? ""}`,
      `wrapping_version=${wrapping.wrapping_version ?? ""}`,
    ].join("\n")
  } catch {
    return "projection=malformed"
  }
}

async function task19FreshSignature(root) {
  const evidence = artifactPath(root, "task-19-live-api.txt")
  const port = await freePort()
  await requireRun(
    "./scripts/qa/live-wallet-api.sh",
    ["--case", "full-happy", "--port", String(port), "--evidence", evidence],
    { timeout: LIVE_TIMEOUT_MS },
  )
  return task19Signature(await readFile(evidence, "utf8"))
}

function task19Signature(text) {
  const selected = text
    .replaceAll(ROOT, "<ROOT>")
    .split(/\r?\n/u)
    .map(normalizeDynamicIds)
    .filter((line) =>
      [
        /^case=/u,
        /^crypto_scope=/u,
        /^transport_observable=/u,
        /^postgres_ready=1$/u,
        /^database_migrations=latest attempts=<N>$/u,
        /^server_ready_http_status=401$/u,
        /^SETUP_OK /u,
        /^http_[a-z0-9_]+_status=/u,
        /^ASSERT_OK /u,
        /^DB_MATERIAL /u,
        /^live_db_material_rows_sha256=<HASH>$/u,
        /^live_db_projection_exporter=/u,
        /^live_db_projection_query_sha256=<HASH>$/u,
        /^db_state /u,
        /^HTTP_TOTAL=/u,
        /^ASSERTIONS_TOTAL=/u,
        /^APPROVED case=/u,
        /^RESULT=/u,
      ].some((pattern) => pattern.test(line)),
    )
  const material = selected.filter((line) => line.startsWith("DB_MATERIAL ")).sort()
  const lines = selected.filter((line) => !line.startsWith("DB_MATERIAL "))
  return [...lines, ...material, projectionSummary(text)].join("\n")
}

function compareFreshSignature(file, taskName, stored, fresh) {
  const storedHash = sha256(stored)
  const freshHash = sha256(fresh)
  if (storedHash !== freshHash) {
    throw new ReviewError("task_evidence_trusted_runner_mismatch", [
      file,
      taskName,
      `stored_signature_sha256=${storedHash}`,
      `fresh_signature_sha256=${freshHash}`,
    ])
  }
  return `trusted_task_runner=pass task=${taskName} signature_sha256=${storedHash}`
}

export async function assertTrustedTaskRunner(file, name, evidenceRoot) {
  const tempRoot = await mkdtemp(path.join(tmpdir(), "final-review-trusted-runner-"))
  try {
    if (name === "task-17-platform-smoke.txt") {
      return compareFreshSignature(
        file,
        name,
        await task17Signature(evidenceRoot),
        await task17FreshSignature(tempRoot),
      )
    }
    if (name === "task-19-live-api.txt") {
      const stored = await readFile(path.join(evidenceRoot, name), "utf8")
      return compareFreshSignature(
        file,
        name,
        task19Signature(stored),
        await task19FreshSignature(tempRoot),
      )
    }
    if (name === "task-20-docs.txt") {
      return compareFreshSignature(
        file,
        name,
        await task20Signature(evidenceRoot),
        await task20FreshSignature(tempRoot),
      )
    }
    return null
  } finally {
    await rm(tempRoot, { recursive: true, force: true })
  }
}
