import { createHash } from "node:crypto"
import { readFile } from "node:fs/promises"
import path from "node:path"
import process from "node:process"
import {
  FORBIDDEN_SERVER_SECRET_KEYS,
  PROTOCOL_ENDPOINT_REGISTRY,
} from "../../packages/protocol/src/index.ts"
import { CONTRACT_FIXTURES } from "../../packages/protocol/test/contract-fixtures.ts"

const FORBIDDEN_KEYS = new Set(FORBIDDEN_SERVER_SECRET_KEYS)
const FORBIDDEN_HTTP_KEYS = [
  ...FORBIDDEN_SERVER_SECRET_KEYS,
  "prf_output",
  "prfoutput",
  "raw_dek",
  "rawdek",
  "wallet_dek",
  "walletdek",
  "wallet_plaintext",
  "walletplaintext",
  "recovery_secret",
  "recoverysecret",
]
const DEFAULT_HTTP_TRANSCRIPTS = [
  ".omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt",
  ".omo/evidence/fido2-prf-cloud-wallet/task-19-live-api-revoked.txt",
]
const LEAK_FIXTURE = "scripts/qa/tests/fixtures/todo18-security/api-prf-output-leak.json"

class QaError extends Error {
  constructor(message, exitCode = 1) {
    super(message)
    this.exitCode = exitCode
  }
}

function digest(value) {
  return createHash("sha256").update(value).digest("hex")
}

function childPath(parent, key) {
  return parent === "$" ? `$.${key}` : `${parent}.${key}`
}

function scanValue(value, currentPath = "$") {
  if (value === null || typeof value !== "object") return []
  if (Array.isArray(value)) {
    return value.flatMap((item, index) => scanValue(item, childPath(currentPath, String(index))))
  }
  return Object.entries(value).flatMap(([key, child]) => {
    const nextPath = childPath(currentPath, key)
    const direct = []
    if (FORBIDDEN_KEYS.has(key)) direct.push({ path: nextPath, kind: "forbidden_key" })
    if (/clientExtensionResults\.prf\.results/u.test(nextPath)) {
      direct.push({ path: nextPath, kind: "prf_results" })
    }
    return [...direct, ...scanValue(child, nextPath)]
  })
}

function jsonBlocks(text) {
  return [...text.matchAll(/<<JSON\n([\s\S]*?)\nJSON/gmu)].map((match) => match[1])
}

function scanHttpTranscript(text) {
  const findings = []
  for (const key of FORBIDDEN_HTTP_KEYS) {
    const pattern = new RegExp(`["']${key}["']\\s*:`, "u")
    if (pattern.test(text)) findings.push({ path: `$.http.${key}`, kind: "forbidden_key" })
  }
  for (const block of jsonBlocks(text)) {
    try {
      findings.push(
        ...scanValue(JSON.parse(block)).map((finding) => ({
          path: `$.http${finding.path.slice(1)}`,
          kind: finding.kind,
        })),
      )
    } catch {
      // Fall through to the raw transcript pattern below.
    }
  }
  if (/["']clientExtensionResults["'][\s\S]*["']prf["'][\s\S]*["']results["']\s*:/u.test(text)) {
    findings.push({ path: "$.http.clientExtensionResults.prf.results", kind: "prf_results" })
  }
  return findings
}

async function readJsonFixture(fixturePath) {
  let raw
  try {
    raw = await readFile(fixturePath, "utf8")
  } catch (error) {
    if (error instanceof Error) throw new QaError(`fixture_unreadable path=${fixturePath}`)
    throw error
  }
  try {
    return JSON.parse(raw)
  } catch {
    throw new QaError(`fixture_malformed path=${fixturePath} sha256=${digest(raw)}`)
  }
}

function assertNoFindings(label, value) {
  const findings = scanValue(value)
  if (findings.length === 0) return
  for (const finding of findings) {
    process.stderr.write(
      `FORBIDDEN_API_FIELD label=${label} path=${finding.path} kind=${finding.kind}\n`,
    )
  }
  throw new QaError(`api_prf_output_leak label=${label} findings=${findings.length}`)
}

async function assertTranscriptNoFindings(transcriptPath) {
  let text
  try {
    text = await readFile(transcriptPath, "utf8")
  } catch {
    throw new QaError(`http_transcript_unreadable path=${transcriptPath}`)
  }
  const findings = scanHttpTranscript(text)
  if (findings.length === 0) return
  for (const finding of findings) {
    process.stderr.write(
      `FORBIDDEN_API_FIELD label=http_transcript:${transcriptPath} path=${finding.path} kind=${finding.kind}\n`,
    )
  }
  throw new QaError(
    `api_prf_output_leak label=http_transcript:${transcriptPath} findings=${findings.length}`,
  )
}

async function assertLeakFixtureFails() {
  const fixture = await readJsonFixture(LEAK_FIXTURE)
  const findings = scanValue(fixture)
  if (findings.length === 0) throw new QaError("leak_fixture_not_detected")
}

function parseArgs(argv) {
  if (argv.length === 0) return { mode: "default", transcripts: DEFAULT_HTTP_TRANSCRIPTS }
  if (argv.length === 2 && argv[0] === "--fixture") return { mode: "fixture", path: argv[1] }
  if (argv.length === 1 && argv[0] === "--help") {
    process.stdout.write(
      "Usage: node scripts/qa/assert-no-prf-output-api.mjs [--fixture PATH] [--http-transcript PATH...]\n",
    )
    process.exit(0)
  }
  const transcripts = []
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] !== "--http-transcript") throw new QaError("unsupported arguments", 2)
    const value = argv[index + 1]
    if (value === undefined || value.length === 0 || value.startsWith("--")) {
      throw new QaError("unsupported arguments", 2)
    }
    transcripts.push(value)
    index += 1
  }
  if (transcripts.length > 0) return { mode: "default", transcripts }
  throw new QaError("unsupported arguments", 2)
}

async function main() {
  const options = parseArgs(process.argv.slice(2))
  if (options.mode === "fixture") {
    const fixturePath = path.normalize(options.path)
    assertNoFindings(fixturePath, await readJsonFixture(fixturePath))
    process.stdout.write(`PRF_OUTPUT_API_FIXTURE_OK path=${fixturePath}\n`)
    return
  }
  for (const contract of Object.values(PROTOCOL_ENDPOINT_REGISTRY)) {
    const fixture = CONTRACT_FIXTURES[contract.id]
    assertNoFindings(`${contract.id}.response`, fixture.response)
  }
  for (const transcript of options.transcripts) {
    await assertTranscriptNoFindings(path.normalize(transcript))
  }
  await assertLeakFixtureFails()
  process.stdout.write(
    `PRF_OUTPUT_API_OK responses=${Object.keys(PROTOCOL_ENDPOINT_REGISTRY).length} http_transcripts=${options.transcripts.length} leak_fixture_detected=1\n`,
  )
}

await main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(`ERROR ${message}\n`)
  process.exitCode = error instanceof QaError ? error.exitCode : 1
})
