#!/usr/bin/env bash
set -euo pipefail

EVIDENCE=".omo/evidence/fido2-prf-cloud-wallet/task-18-db-only-attacker.txt"
FIXTURE="packages/protocol/fixtures/wallet-crypto-v1.json"

usage() {
  cat <<'USAGE'
Usage: ./scripts/qa/db-only-attacker.sh [--evidence PATH] [--fixture PATH]
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --evidence) EVIDENCE="${2:-}"; shift 2 ;;
    --fixture) FIXTURE="${2:-}"; shift 2 ;;
    --help) usage; exit 0 ;;
    *) printf 'ERROR unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$EVIDENCE" ] || { printf 'ERROR missing --evidence value\n' >&2; exit 2; }
mkdir -p "$(dirname "$EVIDENCE")"
printf '# Todo18 DB-only attacker\nRESULT=RUNNING\n' > "$EVIDENCE"
export TODO18_DB_ATTACKER_EVIDENCE="$EVIDENCE"
export TODO18_DB_ATTACKER_FIXTURE="$FIXTURE"

node --input-type=module <<'NODE'
import { createHash } from "node:crypto"
import { readFile, writeFile } from "node:fs/promises"
import process from "node:process"
import {
  WalletCryptoError,
  WalletCryptoVectorFixtureSchema,
  createDekWrappingAad,
  createWalletBlobAad,
  decodeBase64UrlToBytes,
  decryptWalletBlob,
  unwrapWalletDek,
} from "./packages/protocol/src/index.ts"

const evidence = process.env.TODO18_DB_ATTACKER_EVIDENCE
if (evidence === undefined || evidence.length === 0) throw new Error("missing evidence path")
const forbiddenKeys = new Set([
  "prfOutput",
  "kek",
  "rawDEK",
  "walletDEK",
  "walletPlaintext",
  "seed",
  "recoverySecret",
])

function sha256(value) {
  return createHash("sha256").update(value).digest("hex")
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

function dbOnlyProjection(fixture) {
  return {
    wallet: {
      encryptedWalletBlob: fixture.expected.encrypted_wallet_blob,
      encryptedWalletBlobNonce: fixture.inputs.blob_nonce,
      encryptedWalletBlobAad: fixture.expected.wallet_blob_aad,
      encryptedWalletBlobAadHash: fixture.expected.wallet_blob_aad_hash,
      walletId: fixture.inputs.wallet_id,
      walletVersion: fixture.inputs.wallet_version,
    },
    keyWrapping: {
      wrappedDek: fixture.expected.wrapped_dek,
      wrappedDekNonce: fixture.inputs.wrap_nonce,
      wrappedDekAad: fixture.expected.dek_wrapping_aad,
      wrappedDekAadHash: fixture.expected.dek_wrapping_aad_hash,
      wrappingVersion: fixture.inputs.wrapping_version,
    },
  }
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

const fixturePath = process.env.TODO18_DB_ATTACKER_FIXTURE
if (fixturePath === undefined || fixturePath.length === 0) throw new Error("missing fixture path")
const raw = await readFile(fixturePath, "utf8")
let fixture
try {
  fixture = WalletCryptoVectorFixtureSchema.parse(JSON.parse(raw))
} catch (error) {
  await reject(
    [
      "# Todo18 DB-only attacker",
      `started_at=${new Date().toISOString()}`,
      `fixture_sha256=${sha256(raw)}`,
      "malformed_fixture=rejected",
      "RESULT=REJECTED",
    ],
  )
  process.exit()
}
const projection = dbOnlyProjection(fixture)
const projectionText = JSON.stringify(projection)
const forbiddenProjectionKeys = forbiddenProjectionEntries(projection)
const forbiddenValues = [
  fixture.inputs.prf_output,
  fixture.inputs.wallet_dek,
  fixture.inputs.wallet_plaintext,
].filter((value) => projectionText.includes(value))
const walletAad = createWalletBlobAad(JSON.parse(projection.wallet.encryptedWalletBlobAad))
const dekAad = createDekWrappingAad(JSON.parse(projection.keyWrapping.wrappedDekAad))
const encryptedBlob = decodeBase64UrlToBytes(projection.wallet.encryptedWalletBlob)
const wrappedDek = decodeBase64UrlToBytes(projection.keyWrapping.wrappedDek)
const tamperedBlob = Uint8Array.from(encryptedBlob)
tamperedBlob[0] = (tamperedBlob[0] ?? 0) ^ 1
const attackerKey = new Uint8Array(sha256(projectionText).match(/.{2}/gu).slice(0, 32).map((hex) => Number.parseInt(hex, 16)))

const directDecrypt = expectedCryptoFailure(() =>
  decryptWalletBlob({
    key: attackerKey,
    nonce: decodeBase64UrlToBytes(projection.wallet.encryptedWalletBlobNonce),
    ciphertext: encryptedBlob,
    aad: walletAad,
  }),
)
const tamperedDecrypt = expectedCryptoFailure(() =>
  decryptWalletBlob({
    key: attackerKey,
    nonce: decodeBase64UrlToBytes(projection.wallet.encryptedWalletBlobNonce),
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
  forbiddenValues.length === 0 &&
  directDecrypt === "authentication_failed" &&
  tamperedDecrypt === "authentication_failed" &&
  unwrapAttempt === "authentication_failed"
const lines = [
  "# Todo18 DB-only attacker",
  `started_at=${new Date().toISOString()}`,
  `fixture_sha256=${sha256(raw)}`,
  `db_visible_projection_sha256=${sha256(projectionText)}`,
  `db_visible_projection_keys=${Object.keys(projection).join(",")}`,
  `forbidden_projection_keys=${forbiddenProjectionKeys.length}`,
  `forbidden_client_values=${forbiddenValues.length}`,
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
