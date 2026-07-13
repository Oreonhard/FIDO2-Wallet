#!/usr/bin/env bash
set -euo pipefail

EVIDENCE=".omo/evidence/fido2-prf-cloud-wallet/task-18-secret-scan.txt"

usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/secret-scan.sh [--evidence PATH]
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --evidence) EVIDENCE="${2:-}"; shift 2 ;;
    --help) usage; exit 0 ;;
    *) printf 'ERROR unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$EVIDENCE" ] || { printf 'ERROR missing --evidence value\n' >&2; exit 2; }
mkdir -p "$(dirname "$EVIDENCE")"

export TODO18_SECRET_SCAN_EVIDENCE="$EVIDENCE"
export TODO18_SECRET_SCAN_INJECT="${ULW_INJECT_FORBIDDEN_SECRET:-}"
export TODO18_SECRET_SCAN_EXTRA_ROOTS="${TODO18_SECRET_SCAN_EXTRA_ROOTS:-}"

node --input-type=module <<'NODE'
import { createHash } from "node:crypto"
import { readdir, readFile, stat, writeFile } from "node:fs/promises"
import path from "node:path"
import process from "node:process"

const evidence = process.env.TODO18_SECRET_SCAN_EVIDENCE
if (evidence === undefined || evidence.length === 0) throw new Error("missing evidence path")

const seededSentinel = ["ULW", "FORBIDDEN", "PRF", "OUTPUT", "SENTINEL"].join("_")
const secretKeyAliases = [
  "prfOutput",
  "prf_output",
  "prfoutput",
  "kek",
  "KEK",
  "rawDEK",
  "raw_dek",
  "rawdek",
  "walletDEK",
  "wallet_dek",
  "walletdek",
  "walletPlaintext",
  "wallet_plaintext",
  "walletplaintext",
  "seed",
  "recoverySecret",
  "recovery_secret",
  "recoverysecret",
]
const secretKeys = secretKeyAliases.join("|")
const quotedKeyValuePattern = new RegExp(
  `["']?\\b(?<key>${secretKeys})\\b["']?\\s*[:=]\\s*["'](?<value>[A-Za-z0-9_-]{16,})["']`,
  "gu",
)
const unquotedSentinelPattern = new RegExp(
  `["']?\\b(?<key>${secretKeys})\\b["']?\\s*[:=]\\s*(?<value>(?:${seededSentinel}|FORBIDDEN_[A-Z0-9_]+_SENTINEL))\\b`,
  "gu",
)
const standaloneSentinelPattern = new RegExp(
  `\\b(?:${seededSentinel}|FORBIDDEN_[A-Z0-9_]+_SENTINEL)\\b`,
  "gu",
)
const baseRoots = [
  "apps/server/src",
  "apps/server/test",
  "apps/server/migrations",
  "apps/ios/PRFWallet",
  "apps/android/src/main",
  "packages/protocol/src",
  "scripts/qa",
  "docs",
  "README.md",
  ".omo/evidence/fido2-prf-cloud-wallet",
]
const excludedParts = new Set(["node_modules", ".git", ".pnpm", "dist", "build", ".vite"])
const scanFilePattern =
  /\.(?:js|mjs|cjs|ts|mts|cts|tsx|sh|kt|kts|swift|json|md|log|txt|http|sql|dump|snapshot)$/u
const negativeFixtureRoot = path.join("scripts", "qa", "tests", "fixtures", "todo18-security")
const evidenceRoot = path.join(".omo", "evidence", "fido2-prf-cloud-wallet")
const optionalAbsenceCodes = new Set(["ENOENT", "ENOTDIR"])

function hashValue(value) {
  return createHash("sha256").update(value).digest("hex")
}

function redactSensitiveText(value) {
  return value
    .replaceAll(seededSentinel, "[REDACTED:sentinel]")
    .replaceAll(/FORBIDDEN_[A-Z0-9_]+_SENTINEL/gu, "[REDACTED:sentinel]")
}

function filesystemError(op, target, error) {
  const code =
    error && typeof error === "object" && "code" in error ? String(error.code) : "UNKNOWN"
  return { op, path: redactSensitiveText(target), code }
}

function isOptionalAbsence(error) {
  return (
    error &&
    typeof error === "object" &&
    "code" in error &&
    optionalAbsenceCodes.has(String(error.code))
  )
}

async function sourceFiles(scanPath, scanErrors) {
  let entries
  try {
    const info = await stat(scanPath)
    if (info.isFile()) return scanFilePattern.test(path.basename(scanPath)) ? [scanPath] : []
    if (!info.isDirectory()) return []
    entries = await readdir(scanPath, { withFileTypes: true })
  } catch (error) {
    if (!isOptionalAbsence(error)) scanErrors.push(filesystemError("stat_or_readdir", scanPath, error))
    return []
  }
  const files = []
  for (const entry of entries) {
    const entryPath = path.join(scanPath, entry.name)
    if ([...excludedParts].some((part) => entryPath.split(path.sep).includes(part))) continue
    if (entry.isDirectory()) files.push(...(await sourceFiles(entryPath, scanErrors)))
    if (entry.isFile() && scanFilePattern.test(entry.name) && shouldScanFile(entryPath)) {
      files.push(entryPath)
    }
  }
  return files
}

function shouldScanFile(file) {
  const normalized = path.normalize(file)
  if (!normalized.startsWith(`${evidenceRoot}${path.sep}`)) return true
  return /^(?:(?:task-(?:17|18|19|20)|final-review|phase-06|f[1-4])-).+\.(?:md|txt|json|log|http|sql|dump|snapshot)$/u.test(
    path.basename(file),
  )
}

async function scanFile(file, scanErrors) {
  let source
  try {
    source = await readFile(file, "utf8")
  } catch (error) {
    scanErrors.push(filesystemError("read", file, error))
    return []
  }
  const keyed = [...source.matchAll(quotedKeyValuePattern), ...source.matchAll(unquotedSentinelPattern)].map((match) => ({
    file,
    key: match.groups?.key ?? "unknown",
    length: match.groups?.value?.length ?? 0,
    sha256: hashValue(match.groups?.value ?? ""),
    allowed: isAllowedNegativeFixture(file, source, match.groups?.value ?? ""),
  }))
  const standalone = [...source.matchAll(standaloneSentinelPattern)].map((match) => ({
    file,
    key: "standalone_sentinel",
    length: match[0].length,
    sha256: hashValue(match[0]),
    allowed: isAllowedNegativeFixture(file, source, match[0]),
  }))
  return [...keyed, ...standalone]
}

function isAllowedNegativeFixture(file, source, value) {
  const normalized = path.normalize(file)
  if (!normalized.startsWith(`${negativeFixtureRoot}${path.sep}`)) return false
  const lowerSource = source.toLowerCase()
  if (!lowerSource.includes("todo18") || !lowerSource.includes("sentinel")) return false
  return /^FORBIDDEN_[A-Z0-9_]+_SENTINEL$/u.test(value)
}

async function main() {
  await writeFile(evidence, "# Todo18 secret scan\nRESULT=RUNNING\n")
  const extraRoots = (process.env.TODO18_SECRET_SCAN_EXTRA_ROOTS ?? "")
    .split(path.delimiter)
    .filter((root) => root.length > 0)
  const roots = [...baseRoots, ...extraRoots]
  let injectedRoot
  if (process.env.TODO18_SECRET_SCAN_INJECT === "1") {
    const { mkdtemp, rm } = await import("node:fs/promises")
    const { tmpdir } = await import("node:os")
    injectedRoot = await mkdtemp(path.join(tmpdir(), "todo18-secret-scan-"))
    roots.push(injectedRoot)
    await writeFile(
      path.join(injectedRoot, "server-api-transcript.json"),
      JSON.stringify({
        case: "todo18-injected-server-api-fixture",
        purpose: "negative sentinel scanner injection",
        ["prf" + "Output"]: ["ULW", "FORBIDDEN", "PRF", "OUTPUT", "SENTINEL"].join("_"),
      }),
    )
  }

  const allMatches = []
  const scanErrors = []
  for (const root of roots) {
    for (const file of await sourceFiles(root, scanErrors)) {
      allMatches.push(...(await scanFile(file, scanErrors)))
    }
  }
  const allowed = allMatches.filter((finding) => finding.allowed)
  const findings = allMatches.filter((finding) => !finding.allowed)

  const lines = [
    "# Todo18 secret scan",
    `started_at=${new Date().toISOString()}`,
    `roots=${roots.map(redactSensitiveText).join(",")}`,
    `scanned_matches=${allMatches.length}`,
    `allowed_negative_fixture_sentinels=${allowed.length}`,
    `findings=${findings.length}`,
    `scan_errors=${scanErrors.length}`,
  ]
  for (const finding of findings) {
    lines.push(
      `finding file=${redactSensitiveText(finding.file)} key=${finding.key} value_length=${finding.length} value_sha256=${finding.sha256}`,
    )
  }
  for (const error of scanErrors) {
    lines.push(`scan_error op=${error.op} path=${error.path} code=${error.code}`)
  }
  lines.push(findings.length === 0 && scanErrors.length === 0 ? "RESULT=PASS" : "RESULT=REJECTED")
  await writeFile(evidence, `${lines.join("\n")}\n`)

  if (findings.length > 0 || scanErrors.length > 0) {
    process.stderr.write(
      `SECRET_SCAN_REJECTED findings=${findings.length} scan_errors=${scanErrors.length} evidence=${evidence}\n`,
    )
    process.exitCode = 1
  } else {
    process.stdout.write(`SECRET_SCAN_OK findings=0 evidence=${evidence}\n`)
  }
  if (injectedRoot) {
    const { rm } = await import("node:fs/promises")
    await rm(injectedRoot, { recursive: true, force: true })
  }
}

await main().catch(async (error) => {
  const message = error instanceof Error ? error.message : String(error)
  const redactedMessage = redactSensitiveText(message)
  await writeFile(evidence, `# Todo18 secret scan\nerror=${redactedMessage}\nRESULT=REJECTED\n`)
  process.stderr.write(`SECRET_SCAN_ERROR ${redactedMessage}\n`)
  process.exitCode = 2
})
NODE
