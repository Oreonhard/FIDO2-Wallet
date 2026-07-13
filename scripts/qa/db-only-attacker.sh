#!/usr/bin/env bash
set -euo pipefail

EVIDENCE=".omo/evidence/fido2-prf-cloud-wallet/task-18-db-only-attacker.txt"
FIXTURE="packages/protocol/fixtures/wallet-crypto-v1.json"
LIVE_EVIDENCE=".omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt"

usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/db-only-attacker.sh [--evidence PATH] [--fixture PATH] [--live-evidence PATH]
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --evidence) EVIDENCE="${2:-}"; shift 2 ;;
    --fixture) FIXTURE="${2:-}"; shift 2 ;;
    --live-evidence) LIVE_EVIDENCE="${2:-}"; shift 2 ;;
    --help) usage; exit 0 ;;
    *) printf 'ERROR unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$EVIDENCE" ] || { printf 'ERROR missing --evidence value\n' >&2; exit 2; }
mkdir -p "$(dirname "$EVIDENCE")"
printf '# Todo18 DB-only attacker\nRESULT=RUNNING\n' > "$EVIDENCE"
export TODO18_DB_ATTACKER_EVIDENCE="$EVIDENCE"
export TODO18_DB_ATTACKER_FIXTURE="$FIXTURE"
export TODO18_DB_ATTACKER_LIVE_EVIDENCE="$LIVE_EVIDENCE"

node --input-type=module <<'NODE'
import { createHash } from "node:crypto"
import { readFile, writeFile } from "node:fs/promises"
import process from "node:process"
import {
  WalletCryptoError,
  createDekWrappingAad,
  createWalletBlobAad,
  decodeBase64UrlToBytes,
  decryptWalletBlob,
  unwrapWalletDek,
} from "./packages/protocol/src/index.ts"

const evidence = process.env.TODO18_DB_ATTACKER_EVIDENCE
if (evidence === undefined || evidence.length === 0) throw new Error("missing evidence path")
const canonicalLiveEvidence = ".omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt"
const allowFixtureLiveEvidence = process.env.TODO18_DB_ATTACKER_ALLOW_TEST_LIVE_EVIDENCE === "1"
const forbiddenKeys = new Set([
  "prfOutput",
  "prf_output",
  "kek",
  "rawDEK",
  "raw_dek",
  "walletDEK",
  "wallet_dek",
  "walletPlaintext",
  "wallet_plaintext",
  "seed",
  "recoverySecret",
  "recovery_secret",
])

function sha256(value) {
  return createHash("sha256").update(value).digest("hex")
}

function sha256Base64Url(value) {
  return createHash("sha256").update(value).digest("base64url")
}

function sqlLiteral(value) {
  return `'${value.replaceAll("'", "''")}'`
}

function canonicalLiveDbProjectionQuery(walletId) {
  const quotedWalletId = sqlLiteral(walletId)
  return `with active_wrapping as (
  select *
  from wallet_key_wrappings
  where wallet_id=${quotedWalletId} and active=true
  order by created_at desc
  limit 1
)
select json_build_object(
  'schema_version', 'todo18.live-db-projection.v1',
  'projection_source', 'live_db_material',
  'wallet', json_build_object(
    'rp_id', 'wallet.example.test',
    'user_id', w.user_id,
    'wallet_id', w.id,
    'wallet_version', w.wallet_version,
    'blob_version', w.blob_version,
    'dek_id', w.dek_id,
    'aead_alg', w.aead_alg,
    'encrypted_blob', w.encrypted_blob,
    'encrypted_blob_nonce', w.encrypted_blob_nonce,
    'encrypted_blob_aad_hash', w.encrypted_blob_aad_hash
  ),
  'key_wrapping', json_build_object(
    'credential_id', k.credential_id,
    'dek_id', k.dek_id,
    'prf_input_hash', k.prf_input_hash,
    'kdf_alg', k.kdf_alg,
    'kdf_info_hash', k.kdf_info_hash,
    'wrapping_alg', k.wrapping_alg,
    'wrapping_version', k.wrapping_version,
    'wrapped_dek', k.wrapped_dek,
    'wrapped_dek_nonce', k.wrapped_dek_nonce,
    'wrapped_dek_aad_hash', k.wrapped_dek_aad_hash
  )
)
from wallets w
join active_wrapping k on k.wallet_id = w.id
where w.id=${quotedWalletId};`
}

async function reject(lines, status = 1) {
  await writeFile(evidence, `${lines.join("\n")}\n`)
  process.stderr.write(`DB_ONLY_ATTACKER_REJECTED evidence=${evidence}\n`)
  process.exitCode = status
}

function expectedCryptoFailure(action) {
  try {
    action()
  } catch (error) {
    if (error instanceof WalletCryptoError) return error.code
    throw error
  }
  return "unexpected_success"
}

async function readTrustedLiveDbEvidence(path) {
  if (path !== canonicalLiveEvidence && !allowFixtureLiveEvidence) {
    return {
      trusted: false,
      path,
      reason: "trusted_live_db_evidence_noncanonical",
      text: "",
    }
  }
  let text
  try {
    text = await readFile(path, "utf8")
  } catch {
    return {
      trusted: false,
      path,
      reason: "trusted_live_db_evidence_missing",
      text: "",
    }
  }
  const required = [
    /^RESULT=PASS$/mu,
    /^APPROVED case=full-happy$/mu,
    /^case=full-happy$/mu,
    /^command=\.\/scripts\/qa\/live-wallet-api\.sh --case full-happy --port \d+ --evidence \.omo\/evidence\/fido2-prf-cloud-wallet\/task-19-live-api\.txt$/mu,
    /^transport_observable=curl_i_http_status_header_body_transcript$/mu,
    /^database_migrations=latest attempts=\d+$/mu,
    /^ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=/mu,
    /^ASSERT_OK db_key_wrapping_material_stored wallet_id=/mu,
    /^DB_MATERIAL wallet_key_wrappings\..*\.wrapped_dek decoded_length=48 sha256=/mu,
    /^DB_MATERIAL wallet_key_wrappings\..*\.wrapped_dek_nonce decoded_length=12 sha256=/mu,
    /^DB_MATERIAL wallet_key_wrappings\..*\.wrapped_dek_aad_hash decoded_length=32 sha256=/mu,
    /^DB_MATERIAL wallets\.encrypted_blob decoded_length=96 sha256=/mu,
    /^DB_MATERIAL wallets\.encrypted_blob_nonce decoded_length=12 sha256=/mu,
    /^DB_MATERIAL wallets\.encrypted_blob_aad_hash decoded_length=32 sha256=/mu,
    /^ASSERT_OK live_db_only_projection_stored wallet_id=/mu,
    /^db_state wallet_id=.* wallet=active:\d+ encrypted_blob=stored key_wrappings=[1-9]\d* active_key_wrappings=[1-9]\d*$/mu,
    /^HTTP_TOTAL=\d+ .*$/mu,
    /^ASSERTIONS_TOTAL=\d+$/mu,
  ]
  if (!required.every((pattern) => pattern.test(text))) {
    return {
      trusted: false,
      path,
      reason: "trusted_live_db_evidence_incomplete",
      text,
    }
  }
  return { trusted: true, path, reason: "ok", text }
}

function dbMaterialRecords(text) {
  const records = new Map()
  for (const line of liveDbMaterialLines(text)) {
    const match = line.match(
      /^DB_MATERIAL (?<name>\S+) decoded_length=(?<length>\d+) sha256=(?<hash>[A-Za-z0-9_-]+)$/u,
    )
    if (match?.groups === undefined) continue
    records.set(match.groups.name, {
      length: Number.parseInt(match.groups.length, 10),
      hash: match.groups.hash,
    })
  }
  return records
}

function liveDbMaterialLines(text) {
  const lines = text.split(/\r?\n/u)
  const materialHashIndex = lines.findLastIndex((line) =>
    /^live_db_material_rows_sha256=[a-f0-9]{64}$/u.test(line),
  )
  if (materialHashIndex === -1) return lines.filter((line) => line.startsWith("DB_MATERIAL "))
  const previousMaterialHashIndex = lines.findLastIndex(
    (line, index) =>
      index < materialHashIndex && /^live_db_material_rows_sha256=[a-f0-9]{64}$/u.test(line),
  )
  return lines
    .slice(previousMaterialHashIndex + 1, materialHashIndex)
    .filter((line) => line.startsWith("DB_MATERIAL "))
}

function dbMaterialTranscriptHash(text) {
  return sha256(liveDbMaterialLines(text).join("\n"))
}

function lastMatch(text, pattern) {
  let found = null
  for (const match of text.matchAll(pattern)) found = match
  return found
}

function requireLiveProjectionProvenance(text, walletId) {
  const exporter = lastMatch(
    text,
    /^live_db_projection_exporter=(live-wallet-lifecycle\.record_live_db_only_projection)$/gmu,
  )
  const query = lastMatch(text, /^live_db_projection_query_sha256=([a-f0-9]{64})$/gmu)
  const material = lastMatch(text, /^live_db_material_rows_sha256=([a-f0-9]{64})$/gmu)
  if (exporter === null || query === null || material === null) {
    throw new Error("trusted_live_db_projection_provenance_missing")
  }
  const expectedQueryHash = sha256(canonicalLiveDbProjectionQuery(walletId))
  if (query[1] !== expectedQueryHash) {
    throw new Error("trusted_live_db_projection_query_hash_mismatch")
  }
  const actualMaterialHash = dbMaterialTranscriptHash(text)
  if (material[1] !== actualMaterialHash) {
    throw new Error("trusted_live_db_projection_material_hash_mismatch")
  }
  return {
    exporter: exporter[1],
    querySha256: query[1],
    materialRowsSha256: material[1],
  }
}

function base64urlBytes(value) {
  return Buffer.from(value).toString("base64url")
}

function requireString(value, path) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`trusted_live_db_projection_invalid ${path}`)
  }
  return value
}

function requirePositiveInteger(value, path) {
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`trusted_live_db_projection_invalid ${path}`)
  }
  return value
}

function extractLiveProjection(text) {
  const match = lastMatch(text, /^LIVE_DB_ONLY_PROJECTION<<JSON\n([\s\S]*?)\nJSON$/gmu)
  if (match === null) throw new Error("trusted_live_db_projection_missing")
  let projection
  try {
    projection = JSON.parse(match[1])
  } catch {
    throw new Error("trusted_live_db_projection_malformed")
  }
  if (projection?.schema_version !== "todo18.live-db-projection.v1") {
    throw new Error("trusted_live_db_projection_invalid schema_version")
  }
  if (projection?.projection_source !== "live_db_material") {
    throw new Error("trusted_live_db_projection_invalid projection_source")
  }
  const wallet = projection.wallet
  const keyWrapping = projection.key_wrapping
  const normalized = {
    projectionSource: "live_db_material",
    wallet: {
      rpId: requireString(wallet?.rp_id, "wallet.rp_id"),
      userId: requireString(wallet?.user_id, "wallet.user_id"),
      walletId: requireString(wallet?.wallet_id, "wallet.wallet_id"),
      walletVersion: requirePositiveInteger(wallet?.wallet_version, "wallet.wallet_version"),
      blobVersion: requirePositiveInteger(wallet?.blob_version, "wallet.blob_version"),
      dekId: requireString(wallet?.dek_id, "wallet.dek_id"),
      aeadAlg: requireString(wallet?.aead_alg, "wallet.aead_alg"),
      encryptedBlob: requireString(wallet?.encrypted_blob, "wallet.encrypted_blob"),
      encryptedBlobNonce: requireString(wallet?.encrypted_blob_nonce, "wallet.encrypted_blob_nonce"),
      encryptedBlobAadHash: requireString(
        wallet?.encrypted_blob_aad_hash,
        "wallet.encrypted_blob_aad_hash",
      ),
    },
    keyWrapping: {
      credentialId: requireString(keyWrapping?.credential_id, "key_wrapping.credential_id"),
      dekId: requireString(keyWrapping?.dek_id, "key_wrapping.dek_id"),
      prfInputHash: requireString(keyWrapping?.prf_input_hash, "key_wrapping.prf_input_hash"),
      kdfAlg: requireString(keyWrapping?.kdf_alg, "key_wrapping.kdf_alg"),
      kdfInfoHash: requireString(keyWrapping?.kdf_info_hash, "key_wrapping.kdf_info_hash"),
      wrappingAlg: requireString(keyWrapping?.wrapping_alg, "key_wrapping.wrapping_alg"),
      wrappingVersion: requirePositiveInteger(
        keyWrapping?.wrapping_version,
        "key_wrapping.wrapping_version",
      ),
      wrappedDek: requireString(keyWrapping?.wrapped_dek, "key_wrapping.wrapped_dek"),
      wrappedDekNonce: requireString(
        keyWrapping?.wrapped_dek_nonce,
        "key_wrapping.wrapped_dek_nonce",
      ),
      wrappedDekAadHash: requireString(
        keyWrapping?.wrapped_dek_aad_hash,
        "key_wrapping.wrapped_dek_aad_hash",
      ),
    },
  }
  if (normalized.wallet.dekId !== normalized.keyWrapping.dekId) {
    throw new Error("trusted_live_db_projection_invalid dek_id_mismatch")
  }
  return normalized
}

function requireDbMaterialMatch(records, namePattern, bytes, label) {
  for (const [name, record] of records) {
    if (!namePattern.test(name)) continue
    if (record.length === bytes.byteLength && record.hash === sha256Base64Url(bytes)) return true
  }
  throw new Error(`trusted_live_db_projection_material_mismatch ${label}`)
}

function forbiddenProjectionEntries(value, currentPath = "$") {
  if (value === null || typeof value !== "object") return []
  if (Array.isArray(value)) {
    return value.flatMap((entry, index) => forbiddenProjectionEntries(entry, `${currentPath}.${index}`))
  }
  return Object.entries(value).flatMap(([key, child]) => {
    const nextPath = `${currentPath}.${key}`
    const direct = forbiddenKeys.has(key) ? [nextPath] : []
    return [...direct, ...forbiddenProjectionEntries(child, nextPath)]
  })
}

const liveEvidencePath = process.env.TODO18_DB_ATTACKER_LIVE_EVIDENCE
if (liveEvidencePath === undefined || liveEvidencePath.length === 0) throw new Error("missing live evidence path")
const liveEvidence = await readTrustedLiveDbEvidence(liveEvidencePath)
if (!liveEvidence.trusted) {
  await reject([
    "# Todo18 DB-only attacker",
    `started_at=${new Date().toISOString()}`,
    `live_evidence=${liveEvidence.path}`,
    `live_evidence_sha256=${sha256(liveEvidence.text)}`,
    `error=${liveEvidence.reason}`,
    "RESULT=REJECTED",
  ])
  process.exit()
}
let projection
let projectionProvenance
try {
  projection = extractLiveProjection(liveEvidence.text)
  projectionProvenance = requireLiveProjectionProvenance(liveEvidence.text, projection.wallet.walletId)
} catch (error) {
  const message = error instanceof Error ? error.message : String(error)
  await reject(
    [
      "# Todo18 DB-only attacker",
      `started_at=${new Date().toISOString()}`,
      `trusted_live_db_evidence=${liveEvidence.path}`,
      `trusted_live_db_evidence_sha256=${sha256(liveEvidence.text)}`,
      `error=${message}`,
      "RESULT=REJECTED",
    ],
  )
  process.exit()
}
const material = dbMaterialRecords(liveEvidence.text)
try {
  requireDbMaterialMatch(
    material,
    /^wallets\.encrypted_blob$/u,
    decodeBase64UrlToBytes(projection.wallet.encryptedBlob),
    "wallets.encrypted_blob",
  )
  requireDbMaterialMatch(
    material,
    /^wallets\.encrypted_blob_nonce$/u,
    decodeBase64UrlToBytes(projection.wallet.encryptedBlobNonce),
    "wallets.encrypted_blob_nonce",
  )
  requireDbMaterialMatch(
    material,
    /^wallets\.encrypted_blob_aad_hash$/u,
    decodeBase64UrlToBytes(projection.wallet.encryptedBlobAadHash),
    "wallets.encrypted_blob_aad_hash",
  )
  requireDbMaterialMatch(
    material,
    /^wallet_key_wrappings\.[^.]+\.wrapped_dek$/u,
    decodeBase64UrlToBytes(projection.keyWrapping.wrappedDek),
    "wallet_key_wrappings.wrapped_dek",
  )
  requireDbMaterialMatch(
    material,
    /^wallet_key_wrappings\.[^.]+\.wrapped_dek_nonce$/u,
    decodeBase64UrlToBytes(projection.keyWrapping.wrappedDekNonce),
    "wallet_key_wrappings.wrapped_dek_nonce",
  )
  requireDbMaterialMatch(
    material,
    /^wallet_key_wrappings\.[^.]+\.wrapped_dek_aad_hash$/u,
    decodeBase64UrlToBytes(projection.keyWrapping.wrappedDekAadHash),
    "wallet_key_wrappings.wrapped_dek_aad_hash",
  )
} catch (error) {
  const message = error instanceof Error ? error.message : String(error)
  await reject([
    "# Todo18 DB-only attacker",
    `started_at=${new Date().toISOString()}`,
    `trusted_live_db_evidence=${liveEvidence.path}`,
    `trusted_live_db_evidence_sha256=${sha256(liveEvidence.text)}`,
    `error=${message}`,
    "RESULT=REJECTED",
  ])
  process.exit()
}
const projectionText = JSON.stringify(projection)
const forbiddenProjectionKeys = forbiddenProjectionEntries(projection)
const walletAad = createWalletBlobAad({
  purpose: "wallet-blob",
  rp_id: projection.wallet.rpId,
  user_id: projection.wallet.userId,
  wallet_id: projection.wallet.walletId,
  wallet_version: projection.wallet.walletVersion,
  blob_version: projection.wallet.blobVersion,
  dek_id: projection.wallet.dekId,
  aead_alg: projection.wallet.aeadAlg,
})
const dekAad = createDekWrappingAad({
  purpose: "wallet-dek-wrap",
  rp_id: projection.wallet.rpId,
  user_id: projection.wallet.userId,
  wallet_id: projection.wallet.walletId,
  credential_id: projection.keyWrapping.credentialId,
  prf_input_hash: projection.keyWrapping.prfInputHash,
  wrapping_version: projection.keyWrapping.wrappingVersion,
  wrapping_alg: projection.keyWrapping.wrappingAlg,
  kdf_alg: projection.keyWrapping.kdfAlg,
  kdf_info_hash: projection.keyWrapping.kdfInfoHash,
  dek_id: projection.keyWrapping.dekId,
})
const walletAadHashMatches = base64urlBytes(walletAad.hash) === projection.wallet.encryptedBlobAadHash
const dekAadHashMatches = base64urlBytes(dekAad.hash) === projection.keyWrapping.wrappedDekAadHash
const encryptedBlob = decodeBase64UrlToBytes(projection.wallet.encryptedBlob)
const wrappedDek = decodeBase64UrlToBytes(projection.keyWrapping.wrappedDek)
const tamperedBlob = Uint8Array.from(encryptedBlob)
tamperedBlob[0] = (tamperedBlob[0] ?? 0) ^ 1
const attackerKey = new Uint8Array(sha256(projectionText).match(/.{2}/gu).slice(0, 32).map((hex) => Number.parseInt(hex, 16)))

const directDecrypt = expectedCryptoFailure(() =>
  decryptWalletBlob({
    key: attackerKey,
    nonce: decodeBase64UrlToBytes(projection.wallet.encryptedBlobNonce),
    ciphertext: encryptedBlob,
    aad: walletAad,
  }),
)
const tamperedDecrypt = expectedCryptoFailure(() =>
  decryptWalletBlob({
    key: attackerKey,
    nonce: decodeBase64UrlToBytes(projection.wallet.encryptedBlobNonce),
    ciphertext: tamperedBlob,
    aad: walletAad,
  }),
)
const unwrapAttempt = expectedCryptoFailure(() =>
  unwrapWalletDek({
    kek: attackerKey,
    nonce: decodeBase64UrlToBytes(projection.keyWrapping.wrappedDekNonce),
    wrappedDek,
    aad: dekAad,
    expectedWrappingVersion: projection.keyWrapping.wrappingVersion,
  }),
)

const approved =
  forbiddenProjectionKeys.length === 0 &&
  walletAadHashMatches &&
  dekAadHashMatches &&
  directDecrypt === "authentication_failed" &&
  tamperedDecrypt === "authentication_failed" &&
  unwrapAttempt === "authentication_failed"
const lines = [
  "# Todo18 DB-only attacker",
  `started_at=${new Date().toISOString()}`,
  `trusted_live_db_evidence=${liveEvidence.path}`,
  `trusted_live_db_evidence_sha256=${sha256(liveEvidence.text)}`,
  `live_db_projection_exporter=${projectionProvenance.exporter}`,
  `live_db_projection_query_sha256=${projectionProvenance.querySha256}`,
  `live_db_material_rows_sha256=${projectionProvenance.materialRowsSha256}`,
  "projection_source=live_db_material",
  `db_visible_projection_sha256=${sha256(projectionText)}`,
  `db_visible_projection_keys=${Object.keys(projection).join(",")}`,
  `forbidden_projection_keys=${forbiddenProjectionKeys.length}`,
  "forbidden_client_values=not_available_in_live_projection",
  `wallet_aad_hash_match=${walletAadHashMatches ? 1 : 0}`,
  `dek_aad_hash_match=${dekAadHashMatches ? 1 : 0}`,
  `encrypted_wallet_blob_length=${encryptedBlob.byteLength}`,
  `encrypted_wallet_blob_sha256=${sha256(Buffer.from(encryptedBlob))}`,
  `wrapped_dek_length=${wrappedDek.byteLength}`,
  `wrapped_dek_sha256=${sha256(Buffer.from(wrappedDek))}`,
  `attacker_key_source=db_visible_projection_hash`,
  `direct_decrypt=${directDecrypt}`,
  `tampered_decrypt=${tamperedDecrypt}`,
  `wrapped_dek_unwrap=${unwrapAttempt}`,
  "plaintext_marker_recorded=0",
  approved ? "RESULT=PASS" : "RESULT=REJECTED",
]
await writeFile(evidence, `${lines.join("\n")}\n`)

if (!approved) {
  process.stderr.write(`DB_ONLY_ATTACKER_REJECTED evidence=${evidence}\n`)
  process.exitCode = 1
} else {
  process.stdout.write(`DB_ONLY_ATTACKER_OK evidence=${evidence}\n`)
}
NODE
