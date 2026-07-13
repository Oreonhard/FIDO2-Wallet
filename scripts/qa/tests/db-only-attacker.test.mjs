import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const DB_ATTACKER_SCRIPT = "scripts/qa/db-only-attacker.sh"

function bytes(length, value) {
  return Buffer.alloc(length, value).toString("base64url")
}

function base64urlSha256(base64url) {
  return createHash("sha256").update(Buffer.from(base64url, "base64url")).digest("base64url")
}

function dbMaterialLine(name, base64url) {
  return `DB_MATERIAL ${name} decoded_length=${Buffer.from(base64url, "base64url").byteLength} sha256=${base64urlSha256(base64url)}`
}

async function runDbOnlyAttacker(args, env = {}) {
  try {
    const result = await execFileAsync("bash", [DB_ATTACKER_SCRIPT, ...args], {
      env: { ...process.env, ...env },
      timeout: 20_000,
    })
    return { exitCode: 0, output: `${result.stdout}${result.stderr}` }
  } catch (error) {
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      "stdout" in error &&
      "stderr" in error
    ) {
      return {
        exitCode: typeof error.code === "number" ? error.code : 1,
        output: `${error.stdout}${error.stderr}`,
      }
    }
    throw error
  }
}

test("Given no trusted live DB evidence and PATH lacks DB tools When DB-only attacker runs Then it rejects without approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-db-attacker-no-live-"))
  const evidence = join(dir, "db-attacker.txt")
  try {
    const result = await runDbOnlyAttacker(
      ["--evidence", evidence, "--live-evidence", join(dir, "missing-live-api.txt")],
      { PATH: `${dirname(process.execPath)}:/bin:/usr/bin` },
    )
    const report = await readFile(evidence, "utf8")

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=REJECTED$/mu)
    assert.match(report, /trusted_live_db_evidence_noncanonical/u)
    assert.doesNotMatch(`${result.output}\n${report}`, /DB_ONLY_ATTACKER_OK|RESULT=PASS/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given marker-complete live evidence without DB projection When DB-only attacker runs Then it rejects fixture-only approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-db-attacker-no-projection-"))
  const liveEvidence = join(dir, "task-19-live-api.txt")
  const evidence = join(dir, "db-attacker.txt")
  try {
    await writeFile(
      liveEvidence,
      [
        "# forged marker-complete live evidence",
        "case=full-happy",
        "command=./scripts/qa/live-wallet-api.sh --case full-happy --port 43191 --evidence .omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt",
        "transport_observable=curl_i_http_status_header_body_transcript",
        "database_migrations=latest attempts=1",
        "ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=wallet_fake",
        "ASSERT_OK db_key_wrapping_material_stored wallet_id=wallet_fake",
        "DB_MATERIAL wallet_key_wrappings.fake.wrapped_dek decoded_length=48 sha256=aaaaaaaa",
        "DB_MATERIAL wallet_key_wrappings.fake.wrapped_dek_nonce decoded_length=12 sha256=bbbbbbbb",
        "DB_MATERIAL wallet_key_wrappings.fake.wrapped_dek_aad_hash decoded_length=32 sha256=cccccccc",
        "DB_MATERIAL wallets.encrypted_blob decoded_length=96 sha256=dddddddd",
        "DB_MATERIAL wallets.encrypted_blob_nonce decoded_length=12 sha256=eeeeeeee",
        "DB_MATERIAL wallets.encrypted_blob_aad_hash decoded_length=32 sha256=ffffffff",
        "ASSERT_OK live_db_only_projection_stored wallet_id=wallet_fake",
        "db_state wallet_id=wallet_fake wallet=active:2 encrypted_blob=stored key_wrappings=1 active_key_wrappings=1",
        "HTTP_TOTAL=22 HTTP_200=20",
        "ASSERTIONS_TOTAL=40",
        "RESULT=PASS",
        "APPROVED case=full-happy",
        "",
      ].join("\n"),
    )

    const result = await runDbOnlyAttacker(
      ["--evidence", evidence, "--live-evidence", liveEvidence],
      { TODO18_DB_ATTACKER_ALLOW_TEST_LIVE_EVIDENCE: "1" },
    )
    const report = await readFile(evidence, "utf8")

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=REJECTED$/mu)
    assert.match(report, /trusted_live_db_projection_missing/u)
    assert.doesNotMatch(report, /^projection_source=live_db_material$/mu)
    assert.doesNotMatch(`${result.output}\n${report}`, /DB_ONLY_ATTACKER_OK|RESULT=PASS/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given synthetic canonical-looking live projection without exporter query provenance When DB-only attacker runs Then it rejects approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-db-attacker-no-provenance-"))
  const liveEvidence = join(dir, "task-19-live-api.txt")
  const evidence = join(dir, "db-attacker.txt")
  const encryptedBlob = bytes(96, 1)
  const encryptedBlobNonce = bytes(12, 2)
  const encryptedBlobAadHash = bytes(32, 3)
  const wrappedDek = bytes(48, 4)
  const wrappedDekNonce = bytes(12, 5)
  const wrappedDekAadHash = bytes(32, 6)
  const projection = {
    schema_version: "todo18.live-db-projection.v1",
    projection_source: "live_db_material",
    wallet: {
      rp_id: "wallet.example.test",
      user_id: "user_fake",
      wallet_id: "wallet_fake",
      wallet_version: 1,
      blob_version: 1,
      dek_id: "dek_fake",
      aead_alg: "AES-256-GCM",
      encrypted_blob: encryptedBlob,
      encrypted_blob_nonce: encryptedBlobNonce,
      encrypted_blob_aad_hash: encryptedBlobAadHash,
    },
    key_wrapping: {
      credential_id: "credential_fake",
      dek_id: "dek_fake",
      prf_input_hash: "prf_fake",
      kdf_alg: "HKDF-SHA-256",
      kdf_info_hash: "kdf_fake",
      wrapping_alg: "AES-KW",
      wrapping_version: 1,
      wrapped_dek: wrappedDek,
      wrapped_dek_nonce: wrappedDekNonce,
      wrapped_dek_aad_hash: wrappedDekAadHash,
    },
  }
  try {
    await writeFile(
      liveEvidence,
      [
        "# forged canonical-looking live evidence",
        "case=full-happy",
        "command=./scripts/qa/live-wallet-api.sh --case full-happy --port 43191 --evidence .omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt",
        "transport_observable=curl_i_http_status_header_body_transcript",
        "database_migrations=latest attempts=1",
        "ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=wallet_fake",
        "ASSERT_OK db_key_wrapping_material_stored wallet_id=wallet_fake",
        dbMaterialLine("wallet_key_wrappings.fake.wrapped_dek", wrappedDek),
        dbMaterialLine("wallet_key_wrappings.fake.wrapped_dek_nonce", wrappedDekNonce),
        dbMaterialLine("wallet_key_wrappings.fake.wrapped_dek_aad_hash", wrappedDekAadHash),
        dbMaterialLine("wallets.encrypted_blob", encryptedBlob),
        dbMaterialLine("wallets.encrypted_blob_nonce", encryptedBlobNonce),
        dbMaterialLine("wallets.encrypted_blob_aad_hash", encryptedBlobAadHash),
        "ASSERT_OK live_db_only_projection_stored wallet_id=wallet_fake",
        "LIVE_DB_ONLY_PROJECTION<<JSON",
        JSON.stringify(projection),
        "JSON",
        "db_state wallet_id=wallet_fake wallet=active:2 encrypted_blob=stored key_wrappings=1 active_key_wrappings=1",
        "HTTP_TOTAL=22 HTTP_200=20",
        "ASSERTIONS_TOTAL=40",
        "RESULT=PASS",
        "APPROVED case=full-happy",
        "",
      ].join("\n"),
    )

    const result = await runDbOnlyAttacker(
      ["--evidence", evidence, "--live-evidence", liveEvidence],
      { TODO18_DB_ATTACKER_ALLOW_TEST_LIVE_EVIDENCE: "1" },
    )
    const report = await readFile(evidence, "utf8")

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=REJECTED$/mu)
    assert.match(report, /trusted_live_db_projection_provenance_missing/u)
    assert.doesNotMatch(report, /^projection_source=live_db_material$/mu)
    assert.doesNotMatch(`${result.output}\n${report}`, /DB_ONLY_ATTACKER_OK|RESULT=PASS/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given copied canonical-looking live transcript at noncanonical path When DB-only attacker runs Then it rejects approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-db-attacker-noncanonical-"))
  const liveEvidence = join(dir, "task-19-live-api.txt")
  const evidence = join(dir, "db-attacker.txt")
  try {
    await writeFile(
      liveEvidence,
      await readFile(".omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt", "utf8"),
    )

    const result = await runDbOnlyAttacker([
      "--evidence",
      evidence,
      "--live-evidence",
      liveEvidence,
    ])
    const report = await readFile(evidence, "utf8")

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=REJECTED$/mu)
    assert.match(report, /trusted_live_db_evidence_noncanonical/u)
    assert.doesNotMatch(`${result.output}\n${report}`, /DB_ONLY_ATTACKER_OK|RESULT=PASS/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given synthetic live evidence with arbitrary exporter query hash When DB-only attacker runs Then it rejects approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-db-attacker-query-hash-"))
  const liveEvidence = join(dir, "task-19-live-api.txt")
  const evidence = join(dir, "db-attacker.txt")
  try {
    const canonical = await readFile(
      ".omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt",
      "utf8",
    )
    await writeFile(
      liveEvidence,
      canonical.replace(
        /^live_db_projection_query_sha256=[a-f0-9]{64}$/mu,
        `live_db_projection_query_sha256=${"0".repeat(64)}`,
      ),
    )

    const result = await runDbOnlyAttacker(
      ["--evidence", evidence, "--live-evidence", liveEvidence],
      { TODO18_DB_ATTACKER_ALLOW_TEST_LIVE_EVIDENCE: "1" },
    )
    const report = await readFile(evidence, "utf8")

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=REJECTED$/mu)
    assert.match(report, /trusted_live_db_projection_query_hash_mismatch/u)
    assert.doesNotMatch(`${result.output}\n${report}`, /DB_ONLY_ATTACKER_OK|RESULT=PASS/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given canonical live evidence When DB-only attacker runs Then it approves the live projection", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-db-attacker-canonical-live-"))
  const evidence = join(dir, "db-attacker.txt")
  try {
    const result = await runDbOnlyAttacker(["--evidence", evidence])
    const report = await readFile(evidence, "utf8")

    assert.equal(result.exitCode, 0, result.output)
    assert.match(report, /^RESULT=PASS$/mu)
    assert.match(report, /^live_db_projection_query_sha256=[a-f0-9]{64}$/mu)
    assert.doesNotMatch(`${result.output}\n${report}`, /^RESULT=REJECTED$/mu)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
