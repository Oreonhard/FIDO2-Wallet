import { createHash } from "node:crypto"
import { existsSync, readFileSync, writeFileSync } from "node:fs"

const specs = new Map(
  Object.entries({
    d1EphemeralPublicKey: [32, true],
    d2EphemeralPublicKey: [32, true],
    encryptedBlobAad: [32],
    encryptedBlobNonce: [12, true],
    encryptedDekPayload: [48, true],
    encryptedDekPayloadAad: [32],
    encryptedDekPayloadHash: [32],
    encryptedDekPayloadNonce: [12, true],
    encryptedWalletBlob: [96, true],
    kdfSalt: [32, true],
    prfInput: [32],
    wrappedDEK: [48, true],
    wrappedDEKAad: [32],
    wrappedDEKNonce: [12, true],
  }).map(([key, [bytes, distinct = false]]) => [key, { bytes, distinct }]),
)

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"))
}

function writeJson(path, value) {
  writeFileSync(path, `${JSON.stringify(value)}\n`)
}

function decodeMaterial(value, path) {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) throw new Error(`${path} not_base64url`)
  return Buffer.from(value, "base64url")
}

function hashBytes(value) {
  return createHash("sha256").update(value).digest("base64url")
}

function materialEntries(value, prefix = "", entries = []) {
  if (value === null || typeof value !== "object") return entries
  if (Array.isArray(value)) {
    value.forEach((entry, index) => {
      materialEntries(entry, `${prefix}.${index}`, entries)
    })
    return entries
  }
  for (const [key, entry] of Object.entries(value)) {
    const path = prefix.length === 0 ? key : `${prefix}.${key}`
    if (typeof entry === "string" && specs.has(key)) entries.push({ path, key, value: entry })
    materialEntries(entry, path, entries)
  }
  return entries
}

export function metadata(label, path) {
  for (const entry of materialEntries(readJson(path))) {
    const decoded = decodeMaterial(entry.value, entry.path)
    process.stdout.write(
      `MATERIAL ${label}.${entry.path} decoded_length=${decoded.byteLength} sha256=${hashBytes(decoded)}\n`,
    )
  }
}

export function assertMaterial(label, path, ledgerPath) {
  const ledger = ledgerPath === undefined || !existsSync(ledgerPath) ? [] : readJson(ledgerPath)
  for (const entry of materialEntries(readJson(path))) {
    const spec = specs.get(entry.key)
    const decoded = decodeMaterial(entry.value, `${label}.${entry.path}`)
    const hash = hashBytes(decoded)
    if (decoded.byteLength !== spec.bytes) {
      throw new Error(
        `${label}.${entry.path} decoded_length=${decoded.byteLength} expected=${spec.bytes}`,
      )
    }
    const duplicate =
      spec.distinct && !entry.path.startsWith("transferTranscript.")
        ? ledger.find((seen) => seen.sha256 === hash)
        : undefined
    if (duplicate !== undefined) {
      throw new Error(`${label}.${entry.path} duplicates ${duplicate.label}.${duplicate.path}`)
    }
    ledger.push({ label, path: entry.path, key: entry.key, sha256: hash })
  }
  if (ledgerPath !== undefined) writeJson(ledgerPath, ledger)
}
