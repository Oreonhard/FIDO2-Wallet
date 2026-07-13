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

async function assertLeakFixtureFails() {
  const fixture = await readJsonFixture(LEAK_FIXTURE)
  const findings = scanValue(fixture)
  if (findings.length === 0) throw new QaError("leak_fixture_not_detected")
}

function parseArgs(argv) {
  if (argv.length === 0) return { mode: "default" }
  if (argv.length === 2 && argv[0] === "--fixture") return { mode: "fixture", path: argv[1] }
  if (argv.length === 1 && argv[0] === "--help") {
    process.stdout.write("Usage: node scripts/qa/assert-no-prf-output-api.mjs [--fixture PATH]\n")
    process.exit(0)
  }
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
  await assertLeakFixtureFails()
  process.stdout.write(
    `PRF_OUTPUT_API_OK responses=${Object.keys(PROTOCOL_ENDPOINT_REGISTRY).length} leak_fixture_detected=1\n`,
  )
}

await main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(`ERROR ${message}\n`)
  process.exitCode = error instanceof QaError ? error.exitCode : 1
})
