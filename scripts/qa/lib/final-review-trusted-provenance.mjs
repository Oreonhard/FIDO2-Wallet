import { readFile } from "node:fs/promises"
import { ReviewError, sha256 } from "../final-review-contract.mjs"

const TRUSTED_PRODUCERS = new Map([
  ["task-17-platform-smoke.txt", "task17-platform-smoke-aggregate.v1"],
  ["task-19-live-api.txt", "task19-live-wallet-api.v1"],
  ["task-20-docs.txt", "task20-doc-claims-aggregate.v1"],
])

const PRODUCER_SOURCE_PATHS = new Map([
  [
    "task-17-platform-smoke.txt",
    [
      "scripts/qa/assert-domain-binding.mjs",
      "scripts/qa/ios-prf-smoke.sh",
      "scripts/qa/android-prf-smoke.sh",
      "scripts/qa/lib/bounded-process.sh",
    ],
  ],
  [
    "task-19-live-api.txt",
    [
      "scripts/qa/live-wallet-api.sh",
      "scripts/qa/lib/live-wallet-lifecycle.sh",
      "scripts/qa/lib/live-wallet-flow.sh",
      "scripts/qa/lib/wallet-registration-database.sh",
    ],
  ],
  [
    "task-20-docs.txt",
    ["package.json", "scripts/qa/assert-doc-claims.mjs", "scripts/qa/tests/doc-claims.test.mjs"],
  ],
])

function lineDigestMap(text, prefix) {
  const records = new Map()
  const pattern = new RegExp(`^${prefix} path=(\\S+) sha256=([a-f0-9]{64})$`, "gmu")
  for (const match of text.matchAll(pattern)) records.set(match[1], match[2])
  return records
}

function requireTrustedProducer(file, name, text) {
  const producer = TRUSTED_PRODUCERS.get(name)
  if (producer === undefined) return
  if (!text.split(/\r?\n/u).includes(`trusted_producer=${producer}`)) {
    throw new ReviewError("task_evidence_trusted_provenance_missing", [file, producer])
  }
}

export async function requireTrustedSourceProvenance(file, name, text) {
  requireTrustedProducer(file, name, text)
  const paths = PRODUCER_SOURCE_PATHS.get(name)
  if (paths === undefined) return
  const sourceDigests = lineDigestMap(text, "producer_source_sha256")
  for (const sourcePath of paths) {
    const recorded = sourceDigests.get(sourcePath)
    if (recorded === undefined) {
      throw new ReviewError("task_evidence_trusted_provenance_missing", [file, sourcePath])
    }
    const current = sha256(await readFile(sourcePath, "utf8"))
    if (recorded !== current) {
      throw new ReviewError("task_evidence_source_hash_mismatch", [file, sourcePath])
    }
  }
}

export function requireTrustedArtifactDigest(file, text, artifact, artifactText) {
  const artifactDigests = lineDigestMap(text, "artifact_sha256")
  const recorded = artifactDigests.get(artifact)
  if (recorded === undefined) {
    throw new ReviewError("task_evidence_artifact_digest_missing", [file, artifact])
  }
  const current = sha256(artifactText)
  if (recorded !== current) {
    throw new ReviewError("task_evidence_artifact_digest_mismatch", [file, artifact])
  }
}

function sqlLiteral(value) {
  return `'${value.replaceAll("'", "''")}'`
}

function canonicalLiveDbProjectionQuery(walletId) {
  const quoted = sqlLiteral(walletId)
  return `with active_wrapping as (
  select *
  from wallet_key_wrappings
  where wallet_id=${quoted} and active=true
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
where w.id=${quoted};`
}

export function requireTrustedLiveDbQueryHash(file, text) {
  const wallet = text.match(/^ASSERT_OK live_db_only_projection_stored wallet_id=(\S+)$/mu)
  const query = text.match(/^live_db_projection_query_sha256=([a-f0-9]{64})$/mu)
  if (wallet === null || query === null) {
    throw new ReviewError("task_evidence_live_db_query_provenance_missing", [file])
  }
  const expected = sha256(canonicalLiveDbProjectionQuery(wallet[1]))
  if (query[1] !== expected) {
    throw new ReviewError("task_evidence_live_db_query_hash_mismatch", [file])
  }
}
