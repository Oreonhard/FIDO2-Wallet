import { readFile, stat } from "node:fs/promises"
import path from "node:path"
import process from "node:process"

const DOCS = [
  "README.md",
  "docs/security-model.md",
  "docs/api.md",
  "docs/native-prf.md",
  "docs/recovery.md",
  "docs/pairing.md",
  "docs/operations.md",
]

const README_LINKS = [
  "docs/security-model.md",
  "docs/api.md",
  "docs/native-prf.md",
  "docs/recovery.md",
  "docs/pairing.md",
  "docs/operations.md",
]

const REQUIRED_MARKERS = {
  "README.md": "Phase 06 Documentation Set|pnpm docs:check",
  "docs/security-model.md":
    "Non-Custodial Boundary|PRF Output Client Boundary|OS Provider Trust|DB-Only Attacker|Revoke and Rollback Limitation",
  "docs/api.md": "Auth|Create|Unlock|Recovery|Pairing|Revoke|Rotation|Response and Error Caveats",
  "docs/native-prf.md":
    "iOS Smoke Setup|Android Smoke Setup|Associated Domains|Digital Asset Links|DEVICE_UNAVAILABLE",
  "docs/recovery.md":
    "Recovery Warning|Client PRF and Native Provider Requirements|Explicit Exclusions and Limitations",
  "docs/pairing.md": "Pairing Flow|Device Enrollment|Revoke Implications",
  "docs/operations.md": "Smoke and QA Commands|Cleanup|Evidence Expectations|Incident Caveats",
}

const SERVER_RECOVERY_CLAIMS = [
  /\bserver[- ]alone recovery\b/iu,
  /\bserver[- ]only recovery\b/iu,
  /\bserver can (?:recover|restore|decrypt|recreate)\b/iu,
  /\bserver (?:recovers|restores|decrypts|recreates) (?:the )?(?:wallet|key|keys|dek|secret)\b/iu,
  /\brecover (?:the )?wallet without (?:client|native|passkey|prf)\b/iu,
]

const ROLLBACK_GUARANTEE_CLAIMS = [
  /\bserver (?:guarantees|prevents|blocks) rollback\b/iu,
  /\brollback prevention is guaranteed\b/iu,
  /\brevoke (?:deletes|erases|removes) ciphertext already downloaded\b/iu,
]

const LIMITATION_HEADING = /\b(?:exclusions?|limitations?)\b/iu
const API_AUTH_CONTRACTS = [
  ["POST", "/v1/dev/sessions", "none-dev-only"],
  ["GET", "/v1/auth/session", "bearer"],
  ["POST", "/v1/wallets/init", "bearer"],
  ["POST", "/v1/webauthn/registration/verify", "bearer"],
  ["POST", "/v1/wallets/:walletId/prf-self-test/options", "bearer"],
  ["POST", "/v1/wallets/:walletId/prf-self-test/verify", "bearer"],
  ["POST", "/v1/wallets/:walletId/complete", "bearer"],
  ["POST", "/v1/wallets/:walletId/unlock/options", "bearer"],
  ["POST", "/v1/wallets/:walletId/unlock/verify", "bearer"],
  ["POST", "/v1/wallets/:walletId/recovery/wrappings", "bearer"],
  ["POST", "/v1/wallets/:walletId/recovery/options", "bearer"],
  ["POST", "/v1/wallets/:walletId/recovery/complete", "bearer"],
  ["POST", "/v1/wallets/:walletId/pairing/sessions", "bearer"],
  ["POST", "/v1/pairing/:sessionId/join", "bearer"],
  ["POST", "/v1/pairing/:sessionId/approve", "bearer"],
  ["POST", "/v1/pairing/:sessionId/dek-transfer", "bearer"],
  ["POST", "/v1/pairing/:sessionId/complete", "bearer"],
  ["POST", "/v1/wallets/:walletId/credentials/:credentialId/revoke", "bearer"],
  ["POST", "/v1/wallets/:walletId/rotation/options", "bearer"],
  ["POST", "/v1/wallets/:walletId/rotation/complete", "bearer"],
]
const README_ENDPOINTS = [
  ["GET", "/v1/auth/session"],
  ["POST", "/v1/wallets/:walletId/rotation/options"],
  ["POST", "/v1/wallets/:walletId/rotation/complete"],
]

class DocClaimError extends Error {
  constructor(message, details = []) {
    super(message)
    this.details = details
  }
}

async function exists(file) {
  try {
    return (await stat(file)).isFile()
  } catch {
    return false
  }
}

async function readDocs(root) {
  const entries = new Map()
  for (const relative of DOCS) {
    const file = path.join(root, relative)
    if (!(await exists(file))) throw new DocClaimError("missing_doc", [relative])
    const text = await readFile(file, "utf8")
    if (text.trim().length === 0) throw new DocClaimError("empty_doc", [relative])
    entries.set(relative, text)
  }
  return entries
}

function requireIncludes(file, text, marker) {
  if (!text.includes(marker)) throw new DocClaimError("required_marker_missing", [file, marker])
}

function assertRequiredMarkers(entries) {
  for (const [file, markers] of Object.entries(REQUIRED_MARKERS)) {
    const text = entries.get(file)
    for (const marker of markers.split("|")) requireIncludes(file, text, marker)
  }
}

function parseEndpointRows(text) {
  const rows = new Map()
  for (const line of text.split(/\r?\n/u)) {
    const cells = line
      .split("|")
      .slice(1, -1)
      .map((cell) => cell.trim().replace(/^`|`$/gu, ""))
    if (cells.length < 3 || cells[0] === "Method" || /^:?-{3,}:?$/u.test(cells[0])) continue
    rows.set(`${cells[0]}\n${cells[1]}`, cells)
  }
  return rows
}

function assertEndpointRows(file, text, endpoints) {
  const rows = parseEndpointRows(text)
  for (const [method, endpoint] of endpoints) {
    if (!rows.has(`${method}\n${endpoint}`))
      throw new DocClaimError("api_endpoint_missing", [file, method, endpoint])
  }
}

function assertApiAuthContracts(file, text, contracts) {
  const rows = parseEndpointRows(text)
  for (const [method, endpoint, authMode] of contracts) {
    const cells = rows.get(`${method}\n${endpoint}`)
    if (cells === undefined)
      throw new DocClaimError("api_endpoint_missing", [file, method, endpoint])
    if (cells[2] !== authMode) {
      throw new DocClaimError("auth_contract_missing", [
        file,
        method,
        endpoint,
        authMode,
        cells[2] ?? "",
      ])
    }
  }
}

function assertApiSurface(entries) {
  const api = entries.get("docs/api.md")
  const readme = entries.get("README.md")
  assertApiAuthContracts("docs/api.md", api, API_AUTH_CONTRACTS)
  assertEndpointRows("README.md", readme, README_ENDPOINTS)
}

function assertReadmeLinks(entries) {
  const readme = entries.get("README.md")
  for (const link of README_LINKS) {
    const markdownLink = new RegExp(`\\[[^\\]]+\\]\\(\\./${escapeRegExp(link)}\\)`, "u")
    const plainLink = new RegExp(`\\[[^\\]]+\\]\\(${escapeRegExp(link)}\\)`, "u")
    if (!markdownLink.test(readme) && !plainLink.test(readme)) {
      throw new DocClaimError("readme_link_missing", [link])
    }
  }
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")
}

function headingForLine(line, currentHeading) {
  const match = /^(#{1,6})\s+(.+?)\s*#*\s*$/u.exec(line)
  return match ? match[2] : currentHeading
}

function isExplicitLimitationSection(heading) {
  return LIMITATION_HEADING.test(heading)
}

function assertForbiddenClaims(entries) {
  for (const [file, text] of entries) {
    let heading = ""
    const lines = text.split(/\r?\n/u)
    for (const [index, line] of lines.entries()) {
      heading = headingForLine(line, heading)
      const hasServerRecoveryClaim = SERVER_RECOVERY_CLAIMS.some((pattern) => pattern.test(line))
      const hasRollbackGuarantee = ROLLBACK_GUARANTEE_CLAIMS.some((pattern) => pattern.test(line))
      if (
        (hasServerRecoveryClaim || hasRollbackGuarantee) &&
        !isExplicitLimitationSection(heading)
      ) {
        throw new DocClaimError("forbidden_claim_outside_limitation", [
          file,
          String(index + 1),
          line.trim(),
        ])
      }
    }
  }
}

function assertRequiredLimitations(entries) {
  const allText = [...entries.values()].join("\n")
  const securityModel = entries.get("docs/security-model.md")
  const securityRequired = [
    /revocation prevents future unlock responses/iu,
    /cannot delete ciphertext already downloaded/iu,
    /cannot guarantee rollback prevention/iu,
  ]
  for (const pattern of securityRequired) {
    if (!pattern.test(securityModel)) {
      throw new DocClaimError("required_claim_missing", ["docs/security-model.md", String(pattern)])
    }
  }
  const required = [
    /server cannot recreate wallet keys/iu,
    /OS Provider Trust/iu,
    /DEVICE_UNAVAILABLE/iu,
    /Recovery Warning/iu,
  ]
  for (const pattern of required) {
    if (!pattern.test(allText)) {
      throw new DocClaimError("required_claim_missing", [String(pattern)])
    }
  }
}

function parseArgs(argv) {
  const options = { root: "." }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    if (arg === "--root") options.root = argv[++index]
    else if (arg === "--help") {
      process.stdout.write("Usage: node scripts/qa/assert-doc-claims.mjs [--root PATH]\n")
      process.exit(0)
    } else throw new DocClaimError("unsupported_argument", [arg])
  }
  if (options.root === undefined) throw new DocClaimError("missing_root")
  return options
}

async function main() {
  const options = parseArgs(process.argv.slice(2))
  const root = path.resolve(options.root)
  const entries = await readDocs(root)
  assertRequiredMarkers(entries)
  assertReadmeLinks(entries)
  assertApiSurface(entries)
  assertForbiddenClaims(entries)
  assertRequiredLimitations(entries)
  process.stdout.write(`DOC_CLAIMS_OK root=${root} files=${DOCS.length}\n`)
}

await main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(`ERROR ${message}\n`)
  if (error instanceof DocClaimError) {
    for (const detail of error.details) process.stderr.write(`detail=${detail}\n`)
  }
  process.exitCode = 1
})
