import assert from "node:assert/strict"
import {
  copyFile,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { test } from "node:test"
import { pathToFileURL } from "node:url"
import { ReviewError, sha256 } from "../final-review-contract.mjs"
import { requireTrustedLiveDbQueryHash } from "../lib/final-review-trusted-provenance.mjs"
import { runFinalReview } from "./helpers/final-review-contract-fixtures.mjs"

const EVIDENCE_ROOT = ".omo/evidence/fido2-prf-cloud-wallet"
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
const TASK17_AGGREGATE = "task-17-platform-smoke.txt"

async function sourceDigestLine(sourcePath) {
  return `producer_source_sha256 path=${sourcePath} sha256=${sha256(await readFile(sourcePath, "utf8"))}`
}

async function artifactDigestLine(artifactPath) {
  return `artifact_sha256 path=${artifactPath} sha256=${sha256(await readFile(artifactPath, "utf8"))}`
}

async function withSymlinkedWorkspace(action) {
  const sourceRoot = process.cwd()
  const root = await mkdtemp(path.join(tmpdir(), "final-review-canonical-provenance-"))
  try {
    for (const entry of await readdir(sourceRoot)) {
      if (entry === ".git" || entry === ".omo") continue
      await symlink(path.join(sourceRoot, entry), path.join(root, entry))
    }
    await mkdir(path.join(root, EVIDENCE_ROOT), { recursive: true })
    return await action({ root, sourceRoot })
  } finally {
    process.chdir(sourceRoot)
    await rm(root, { recursive: true, force: true })
  }
}

function symlinkedEvidencePath(root, name) {
  return path.join(root, EVIDENCE_ROOT, name)
}

async function copyTask17CanonicalEvidence(sourceRoot, root, files = [TASK17_AGGREGATE]) {
  for (const name of [...files, ...TASK17_ARTIFACTS]) {
    await copyFile(path.join(sourceRoot, EVIDENCE_ROOT, name), path.join(root, EVIDENCE_ROOT, name))
  }
}

async function importProvenance(sourceRoot) {
  const url = pathToFileURL(path.join(sourceRoot, "scripts/qa/lib/final-review-provenance.mjs"))
  return import(`${url.href}?canonical_provenance_test=${process.pid}_${Date.now()}`)
}

function copiedTask17Metadata(text) {
  return text
    .split(/\r?\n/u)
    .filter(
      (line) =>
        line.startsWith("trusted_producer=") ||
        line.startsWith("producer_source_sha256 ") ||
        line.startsWith("artifact_sha256 "),
    )
}

function forgedTask17Aggregate(metadata) {
  return [
    "# forged aggregate: producer was not invoked",
    "task=17",
    ...metadata,
    "- scenario=literal production domain binding assertion",
    "  invocation=./scripts/qa/assert-domain-binding.mjs --prod",
    "  observable=DOMAIN_BINDING_APPROVED; exit_code=0",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-assert-domain-binding-prod.txt",
    "- scenario=literal iOS fake PRF smoke",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-ios-fake.txt",
    "- scenario=literal Android fake PRF smoke",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-android-fake.txt",
    "- scenario=literal iOS real PRF smoke without env/device",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-ios-real.txt",
    "- scenario=literal Android real PRF smoke without env/device",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-android-real.txt",
    "observable=DEVICE_UNAVAILABLE",
    "RESULT=PASS",
    "",
  ].join("\n")
}

function sqlLiteral(value) {
  return `'${value.replaceAll("'", "''")}'`
}

function validTask19QueryHash(walletId) {
  const quoted = sqlLiteral(walletId)
  return sha256(`with active_wrapping as (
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
where w.id=${quoted};`)
}

async function syntheticTask17() {
  return [
    "# synthetic Task17",
    "task=17",
    "trusted_producer=task17-platform-smoke-aggregate.v1",
    await sourceDigestLine("scripts/qa/assert-domain-binding.mjs"),
    await sourceDigestLine("scripts/qa/ios-prf-smoke.sh"),
    await sourceDigestLine("scripts/qa/android-prf-smoke.sh"),
    await sourceDigestLine("scripts/qa/lib/bounded-process.sh"),
    ...(await Promise.all(
      TASK17_ARTIFACTS.map((name) => artifactDigestLine(path.join(EVIDENCE_ROOT, name))),
    )),
    "- scenario=literal production domain binding assertion",
    "  invocation=./scripts/qa/assert-domain-binding.mjs --prod",
    "  observable=DOMAIN_BINDING_APPROVED; exit_code=0",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-assert-domain-binding-prod.txt",
    "- scenario=literal iOS fake PRF smoke",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-ios-fake.txt",
    "- scenario=literal Android fake PRF smoke",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-android-fake.txt",
    "- scenario=literal iOS real PRF smoke without env/device",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-ios-real.txt",
    "- scenario=literal Android real PRF smoke without env/device",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-android-real.txt",
    "observable=DEVICE_UNAVAILABLE",
    "RESULT=PASS",
    "",
  ].join("\n")
}

async function syntheticTask19() {
  const walletId = "wallet_synthetic"
  return [
    "# synthetic Task19",
    "transport_observable=curl_i_http_status_header_body_transcript",
    "trusted_producer=task19-live-wallet-api.v1",
    await sourceDigestLine("scripts/qa/live-wallet-api.sh"),
    await sourceDigestLine("scripts/qa/lib/live-wallet-lifecycle.sh"),
    await sourceDigestLine("scripts/qa/lib/live-wallet-flow.sh"),
    await sourceDigestLine("scripts/qa/lib/wallet-registration-database.sh"),
    "case=full-happy",
    "command=./scripts/qa/live-wallet-api.sh --case full-happy --port 43191 --evidence .omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt",
    "database_migrations=latest attempts=1",
    `ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=${walletId}`,
    `ASSERT_OK db_key_wrapping_material_stored wallet_id=${walletId}`,
    `ASSERT_OK live_db_only_projection_stored wallet_id=${walletId}`,
    "live_db_projection_exporter=live-wallet-lifecycle.record_live_db_only_projection",
    `live_db_projection_query_sha256=${validTask19QueryHash(walletId)}`,
    `live_db_material_rows_sha256=${"1".repeat(64)}`,
    "DB_MATERIAL wallet_key_wrappings.synthetic.wrapped_dek decoded_length=48 sha256=synthetic",
    "DB_MATERIAL wallets.encrypted_blob decoded_length=96 sha256=synthetic",
    "LIVE_DB_ONLY_PROJECTION<<JSON",
    '{"schema_version":"todo18.live-db-projection.v1","projection_source":"live_db_material"}',
    "JSON",
    "db_state wallet_id=wallet_synthetic encrypted_blob=stored key_wrappings=1",
    "HTTP_TOTAL=1 HTTP_200=1",
    "ASSERTIONS_TOTAL=1",
    "APPROVED case=full-happy",
    "RESULT=PASS",
    "",
  ].join("\n")
}

async function syntheticTask20() {
  return [
    "task=20",
    "trusted_producer=task20-doc-claims-aggregate.v1",
    await sourceDigestLine("package.json"),
    await sourceDigestLine("scripts/qa/assert-doc-claims.mjs"),
    await sourceDigestLine("scripts/qa/tests/doc-claims.test.mjs"),
    ...(await Promise.all(
      TASK20_ARTIFACTS.map((name) => artifactDigestLine(path.join(EVIDENCE_ROOT, name))),
    )),
    "scenario=docs happy claim check",
    "invocation=pnpm docs:check",
    "DOC_CLAIMS_OK root=/tmp files=7",
    "artifact=.omo/evidence/fido2-prf-cloud-wallet/phase-06-f1-task20-docs-check.log",
    "scenario=direct claim checker",
    "invocation=node scripts/qa/assert-doc-claims.mjs",
    "artifact=.omo/evidence/fido2-prf-cloud-wallet/phase-06-f1-task20-direct-doc-claims.log",
    "scenario=doc claim regression tests",
    "invocation=node --test scripts/qa/tests/doc-claims.test.mjs",
    "artifact=.omo/evidence/fido2-prf-cloud-wallet/phase-06-f1-task20-doc-claims-test.log",
    "RESULT=PASS",
    "",
  ].join("\n")
}

test("Given genuine Task17 child artifacts and copied provenance When aggregate body is forged Then task evidence rejects it", async () => {
  await withSymlinkedWorkspace(async ({ root, sourceRoot }) => {
    await copyTask17CanonicalEvidence(sourceRoot, root, [])
    const canonical = await readFile(path.join(sourceRoot, EVIDENCE_ROOT, TASK17_AGGREGATE), "utf8")
    await writeFile(
      path.join(root, EVIDENCE_ROOT, TASK17_AGGREGATE),
      forgedTask17Aggregate(copiedTask17Metadata(canonical)),
    )
    process.chdir(root)
    const { requireTaskEvidence } = await importProvenance(sourceRoot)

    await assert.rejects(
      () => requireTaskEvidence(path.join(EVIDENCE_ROOT, TASK17_AGGREGATE)),
      (error) => {
        assert.equal(
          error instanceof ReviewError && error.message,
          "task_evidence_aggregate_contract_untrusted",
        )
        return true
      },
    )
  })
})

test("Given canonical Task17 evidence with duplicate PASS controls When task evidence validates Then it rejects without repair", async () => {
  await withSymlinkedWorkspace(async ({ root, sourceRoot }) => {
    await copyTask17CanonicalEvidence(sourceRoot, root)
    const task17 = path.join(root, EVIDENCE_ROOT, TASK17_AGGREGATE)
    const canonical = await readFile(task17, "utf8")
    await writeFile(task17, `${canonical}RESULT=PASS\n`)
    process.chdir(root)
    const { requireTaskEvidence } = await importProvenance(sourceRoot)

    await assert.rejects(
      () => requireTaskEvidence(path.join(EVIDENCE_ROOT, TASK17_AGGREGATE)),
      (error) => {
        assert.equal(error instanceof ReviewError && error.message, "malformed_evidence_contract")
        return true
      },
    )
    const resultCount = (await readFile(task17, "utf8")).match(/^RESULT=PASS$/gmu)?.length ?? 0
    assert.equal(resultCount, 2)
  })
})

test("Given marker-complete synthetic evidence at canonical paths When plan compliance runs Then trusted provenance rejects it", async () => {
  await withSymlinkedWorkspace(async ({ root }) => {
    const task17 = symlinkedEvidencePath(root, "task-17-platform-smoke.txt")
    const task19 = symlinkedEvidencePath(root, "task-19-live-api.txt")
    const task20 = symlinkedEvidencePath(root, "task-20-docs.txt")
    const task17Artifacts = TASK17_ARTIFACTS.map((name) => symlinkedEvidencePath(root, name))
    const task20Artifacts = TASK20_ARTIFACTS.map((name) => symlinkedEvidencePath(root, name))
    const review = symlinkedEvidencePath(
      root,
      `final-review-synthetic-provenance-${process.pid}.md`,
    )

    await writeFile(task17Artifacts[0], "DOMAIN_BINDING_APPROVED mode=prod\n")
    await writeFile(task17Artifacts[1], "platform=ios\nmode=fake\nRESULT=APPROVED\n")
    await writeFile(task17Artifacts[2], "platform=android\nmode=fake\nRESULT=APPROVED\n")
    await writeFile(
      task17Artifacts[3],
      "platform=ios\nmode=real\nDEVICE_UNAVAILABLE reason=missing_required_env\nRESULT=DEVICE_UNAVAILABLE\n",
    )
    await writeFile(
      task17Artifacts[4],
      "platform=android\nmode=real\nDEVICE_UNAVAILABLE reason=missing_required_env\nRESULT=DEVICE_UNAVAILABLE\n",
    )
    await writeFile(task20Artifacts[0], "DOC_CLAIMS_OK root=/tmp files=7\n")
    await writeFile(task20Artifacts[1], "DOC_CLAIMS_OK root=/tmp files=7\n")
    await writeFile(task20Artifacts[2], "tests 15\npass 15\nfail 0\n")
    process.chdir(root)
    await writeFile(task17, await syntheticTask17())
    await writeFile(task19, await syntheticTask19())
    await writeFile(task20, await syntheticTask20())

    const result = await runFinalReview([
      "--lane",
      "plan-compliance",
      "--root",
      path.join(EVIDENCE_ROOT),
      "--evidence",
      review,
    ])
    const text = await readFile(review, "utf8")

    assert.equal(result.exitCode, 1, result.output)
    assert.match(text, /task_evidence_aggregate_contract_untrusted/u)
    assert.doesNotMatch(text, /task_evidence_noncanonical/u)
    assert.doesNotMatch(text, /task_evidence_trusted_provenance_missing/u)
    assert.match(text, /RESULT=REJECTED/u)
    assert.doesNotMatch(text, /APPROVED/u)
  })
})

test("Given arbitrary live DB query hash When trusted provenance checks run Then it rejects the hash", () => {
  assert.throws(
    () =>
      requireTrustedLiveDbQueryHash(
        "task-19-live-api.txt",
        [
          "ASSERT_OK live_db_only_projection_stored wallet_id=wallet_synthetic",
          `live_db_projection_query_sha256=${"0".repeat(64)}`,
          "",
        ].join("\n"),
      ),
    (error) => {
      assert.equal(
        error instanceof ReviewError && error.message,
        "task_evidence_live_db_query_hash_mismatch",
      )
      return true
    },
  )
})
