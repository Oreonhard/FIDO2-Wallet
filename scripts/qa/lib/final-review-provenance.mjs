import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import { lstatSync, readFileSync, readlinkSync } from "node:fs"
import { readFile, stat } from "node:fs/promises"
import path from "node:path"
import { ReviewError, readContract, sha256 } from "../final-review-contract.mjs"
import {
  requireTrustedArtifactDigest,
  requireTrustedLiveDbQueryHash,
  requireTrustedSourceProvenance,
} from "./final-review-trusted-provenance.mjs"
import { assertTrustedTaskRunner } from "./final-review-trusted-runner.mjs"

const MAX_EVIDENCE_AGE_MS = 72 * 60 * 60 * 1000
const MAX_FUTURE_EVIDENCE_MTIME_MS = 5_000
const CANONICAL_EVIDENCE_ROOT = ".omo/evidence/fido2-prf-cloud-wallet"
const CANONICAL_TASK_EVIDENCE = new Set([
  "task-17-platform-smoke.txt",
  "task-19-live-api.txt",
  "task-20-docs.txt",
])
const TASK_MARKERS = new Map([
  [
    "task-17-platform-smoke.txt",
    [
      /^task=17$/mu,
      /^\s*-?\s*scenario=literal production domain binding assertion$/mu,
      /^\s*invocation=\.\/scripts\/qa\/assert-domain-binding\.mjs --prod$/mu,
      /^\s*observable=DOMAIN_BINDING_APPROVED; exit_code=0$/mu,
      /task-17-ios-fake\.txt/u,
      /task-17-android-fake\.txt/u,
      /DEVICE_UNAVAILABLE/u,
      /^\s*-?\s*artifact=/mu,
    ],
  ],
  [
    "task-18-security-qa.txt",
    [
      /^generated_by=todo18-manual-qa-runner$/mu,
      /^schema_version=todo18\.manual-qa\.v1$/mu,
      /^command=/mu,
      /^class=/mu,
    ],
  ],
  [
    "task-19-live-api.txt",
    [
      /^transport_observable=curl_i_http_status_header_body_transcript$/mu,
      /^case=full-happy$/mu,
      /^command=\.\/scripts\/qa\/live-wallet-api\.sh --case full-happy --port \d+ --evidence \.omo\/evidence\/fido2-prf-cloud-wallet\/task-19-live-api\.txt$/mu,
      /^database_migrations=latest attempts=\d+$/mu,
      /^ASSERT_OK db_encrypted_wallet_blob_stored wallet_id=/mu,
      /^ASSERT_OK db_key_wrapping_material_stored wallet_id=/mu,
      /^ASSERT_OK live_db_only_projection_stored wallet_id=/mu,
      /^live_db_projection_exporter=live-wallet-lifecycle\.record_live_db_only_projection$/mu,
      /^live_db_projection_query_sha256=[a-f0-9]{64}$/mu,
      /^live_db_material_rows_sha256=[a-f0-9]{64}$/mu,
      /^DB_MATERIAL wallet_key_wrappings\..*\.wrapped_dek decoded_length=48 sha256=/mu,
      /^DB_MATERIAL wallets\.encrypted_blob decoded_length=96 sha256=/mu,
      /^LIVE_DB_ONLY_PROJECTION<<JSON$/mu,
      /^db_state wallet_id=.* encrypted_blob=stored /mu,
      /^HTTP_TOTAL=\d+ /mu,
      /^ASSERTIONS_TOTAL=\d+$/mu,
      /^APPROVED case=full-happy$/mu,
    ],
  ],
  [
    "task-20-docs.txt",
    [
      /^task=20$/mu,
      /^scenario=docs happy claim check$/mu,
      /^invocation=pnpm docs:check$/mu,
      /^scenario=direct claim checker$/mu,
      /^scenario=doc claim regression tests$/mu,
      /DOC_CLAIMS_OK/u,
      /^artifact=/mu,
    ],
  ],
])

function canonicalEvidencePath(name) {
  return path.resolve(CANONICAL_EVIDENCE_ROOT, name)
}

function isCanonicalEvidenceFile(file, name) {
  return path.resolve(file) === canonicalEvidencePath(name)
}

function requireCanonicalTaskEvidence(file, name) {
  if (!CANONICAL_TASK_EVIDENCE.has(name)) return
  if (!isCanonicalEvidenceFile(file, name)) {
    throw new ReviewError("task_evidence_noncanonical", [
      file,
      path.join(CANONICAL_EVIDENCE_ROOT, name),
    ])
  }
}

function requireCanonicalArtifactPath(file, artifact) {
  const basename = path.basename(artifact)
  if (path.resolve(artifact) !== canonicalEvidencePath(basename)) {
    throw new ReviewError("task_evidence_artifact_noncanonical", [
      file,
      artifact,
      path.join(CANONICAL_EVIDENCE_ROOT, basename),
    ])
  }
}

function gitValue(args) {
  const result = spawnSync("git", args, { encoding: "utf8", timeout: 5_000 })
  return result.status === 0 ? result.stdout.trim() : "unavailable"
}

function currentUntrackedContentSha256() {
  const result = spawnSync("git", ["ls-files", "--others", "--exclude-standard", "-z"], {
    encoding: "buffer",
    timeout: 5_000,
  })
  if (result.status !== 0) return "unavailable"
  const files = result.stdout
    .toString("utf8")
    .split("\0")
    .filter((file) => file.length > 0)
    .sort()
  const hash = createHash("sha256")
  for (const file of files) {
    try {
      const info = lstatSync(file)
      hash.update(file)
      hash.update("\0")
      hash.update(info.isSymbolicLink() ? Buffer.from(readlinkSync(file)) : readFileSync(file))
      hash.update("\0")
    } catch {
      hash.update(file)
      hash.update("\0unavailable\0")
    }
  }
  return hash.digest("hex")
}

export function currentGitMetadata() {
  const diff = gitValue(["diff", "HEAD", "--binary"])
  const status = gitValue(["status", "--short", "--untracked-files=all"])
  const dirtyFiles = status === "unavailable" || status.length === 0 ? [] : status.split(/\r?\n/u)
  return {
    head: gitValue(["rev-parse", "HEAD"]),
    tree: gitValue(["rev-parse", "HEAD^{tree}"]),
    diffSha256: sha256(diff),
    dirtyFileCount: dirtyFiles.length,
    dirtyFileListSha256: sha256(dirtyFiles.join("\n")),
    untrackedContentSha256: currentUntrackedContentSha256(),
  }
}

function artifactPaths(text) {
  return text
    .split(/\r?\n/u)
    .flatMap((line) => {
      const match = line.match(/^\s*artifact=(.+)$/u)
      if (match === null) return []
      return match[1].split(";").map((entry) => entry.trim())
    })
    .filter((entry) => entry.length > 0)
}

async function requireArtifactMarkers(file, text, requiredArtifacts) {
  const byBasename = new Map(
    artifactPaths(text).map((artifact) => [path.basename(artifact), artifact]),
  )
  for (const [basename, markers] of requiredArtifacts) {
    const artifact = byBasename.get(basename)
    if (artifact === undefined) throw new ReviewError("task_evidence_untrusted", [file, basename])
    requireCanonicalArtifactPath(file, artifact)
    const resolved = path.resolve(artifact)
    let artifactText
    try {
      artifactText = await readFile(resolved, "utf8")
    } catch {
      throw new ReviewError("task_evidence_artifact_missing", [file, artifact])
    }
    if (artifactText.length === 0) {
      throw new ReviewError("task_evidence_artifact_empty", [file, artifact])
    }
    requireTrustedArtifactDigest(file, text, artifact, artifactText)
    if (!markers.every((marker) => marker.test(artifactText))) {
      throw new ReviewError("task_evidence_artifact_untrusted", [file, artifact])
    }
  }
}

const shellDefault = (name) => `\${${name}:-}`
const IOS_REAL_INVOCATION = [
  `IOS_PRF_SMOKE_DEVICE_ID=${shellDefault("IOS_PRF_SMOKE_DEVICE_ID")}`,
  `IOS_PRF_SMOKE_RP_ID=${shellDefault("IOS_PRF_SMOKE_RP_ID")}`,
  `IOS_PRF_SMOKE_ORIGIN=${shellDefault("IOS_PRF_SMOKE_ORIGIN")}`,
  `IOS_PRF_SMOKE_ASSOCIATED_DOMAIN=${shellDefault("IOS_PRF_SMOKE_ASSOCIATED_DOMAIN")}`,
  "./scripts/qa/ios-prf-smoke.sh --real --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-ios-real.txt",
].join(" ")
const ANDROID_REAL_INVOCATION = [
  `ANDROID_PRF_SMOKE_SERIAL=${shellDefault("ANDROID_PRF_SMOKE_SERIAL")}`,
  `ANDROID_PRF_SMOKE_RP_ID=${shellDefault("ANDROID_PRF_SMOKE_RP_ID")}`,
  `ANDROID_PRF_SMOKE_ORIGIN=${shellDefault("ANDROID_PRF_SMOKE_ORIGIN")}`,
  `ANDROID_PRF_SMOKE_PACKAGE=${shellDefault("ANDROID_PRF_SMOKE_PACKAGE")}`,
  `ANDROID_PRF_SMOKE_SHA256_CERT=${shellDefault("ANDROID_PRF_SMOKE_SHA256_CERT")}`,
  "./scripts/qa/android-prf-smoke.sh --real --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-android-real.txt",
].join(" ")

function requireTask17AggregateContract(file, text) {
  const exactLines = new Set([
    "# Todo17 platform domain binding and PRF smoke aggregate",
    "task=17",
    "trusted_producer=task17-platform-smoke-aggregate.v1",
    "- scenario=literal production domain binding assertion",
    "  invocation=./scripts/qa/assert-domain-binding.mjs --prod",
    "  observable=DOMAIN_BINDING_APPROVED; exit_code=0",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-assert-domain-binding-prod.txt",
    "- scenario=literal iOS fake PRF smoke",
    "  invocation=./scripts/qa/ios-prf-smoke.sh --fake --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-ios-fake.txt",
    "  observable=APPROVED platform=ios mode=fake; exit_code=0; evidence RESULT=APPROVED",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-ios-fake.txt",
    "- scenario=literal Android fake PRF smoke",
    "  invocation=./scripts/qa/android-prf-smoke.sh --fake --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-android-fake.txt",
    "  observable=APPROVED platform=android mode=fake; exit_code=0; evidence RESULT=APPROVED",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-android-fake.txt",
    "- scenario=literal iOS real PRF smoke without env/device",
    `  invocation=${IOS_REAL_INVOCATION}`,
    "  observable=DEVICE_UNAVAILABLE; exit_code=0; missing_env lists IOS_PRF_SMOKE_DEVICE_ID,IOS_PRF_SMOKE_RP_ID,IOS_PRF_SMOKE_ORIGIN,IOS_PRF_SMOKE_ASSOCIATED_DOMAIN",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-ios-real.txt",
    "- scenario=literal Android real PRF smoke without env/device",
    `  invocation=${ANDROID_REAL_INVOCATION}`,
    "  observable=DEVICE_UNAVAILABLE; exit_code=0; missing_env lists ANDROID_PRF_SMOKE_SERIAL,ANDROID_PRF_SMOKE_RP_ID,ANDROID_PRF_SMOKE_ORIGIN,ANDROID_PRF_SMOKE_PACKAGE,ANDROID_PRF_SMOKE_SHA256_CERT",
    "  artifact=.omo/evidence/fido2-prf-cloud-wallet/task-17-android-real.txt",
    "RESULT=PASS",
  ])
  const trustedMetadata = [
    /^producer_source_sha256 path=scripts\/qa\/(?:assert-domain-binding\.mjs|ios-prf-smoke\.sh|android-prf-smoke\.sh|lib\/bounded-process\.sh) sha256=[a-f0-9]{64}$/u,
    /^artifact_sha256 path=\.omo\/evidence\/fido2-prf-cloud-wallet\/(?:task-17-assert-domain-binding-prod\.txt|task-17-ios-fake\.txt|task-17-android-fake\.txt|task-17-ios-real\.txt|task-17-android-real\.txt) sha256=[a-f0-9]{64}$/u,
  ]
  const lines = text.split(/\r?\n/u).filter((line) => line.length > 0)
  for (const line of lines) {
    if (exactLines.has(line) || trustedMetadata.some((pattern) => pattern.test(line))) continue
    throw new ReviewError("task_evidence_aggregate_contract_untrusted", [file, line])
  }
  const missing = [...exactLines].filter((line) => !lines.includes(line))
  if (missing.length > 0) {
    throw new ReviewError("task_evidence_aggregate_contract_untrusted", [file, missing[0]])
  }
}

async function requireTaskArtifactStructure(file, text) {
  const name = file.split("/").at(-1)
  if (name === "task-17-platform-smoke.txt") {
    requireTask17AggregateContract(file, text)
    await requireArtifactMarkers(file, text, [
      ["task-17-assert-domain-binding-prod.txt", [/^DOMAIN_BINDING_APPROVED mode=prod$/mu]],
      ["task-17-ios-fake.txt", [/^platform=ios$/mu, /^mode=fake$/mu, /^RESULT=APPROVED$/mu]],
      [
        "task-17-android-fake.txt",
        [/^platform=android$/mu, /^mode=fake$/mu, /^RESULT=APPROVED$/mu],
      ],
      [
        "task-17-ios-real.txt",
        [
          /^platform=ios$/mu,
          /^mode=real$/mu,
          /^DEVICE_UNAVAILABLE /mu,
          /^RESULT=DEVICE_UNAVAILABLE$/mu,
        ],
      ],
      [
        "task-17-android-real.txt",
        [
          /^platform=android$/mu,
          /^mode=real$/mu,
          /^DEVICE_UNAVAILABLE /mu,
          /^RESULT=DEVICE_UNAVAILABLE$/mu,
        ],
      ],
    ])
  }
  if (name === "task-20-docs.txt") {
    await requireArtifactMarkers(file, text, [
      ["phase-06-f1-task20-docs-check.log", [/^DOC_CLAIMS_OK /mu]],
      ["phase-06-f1-task20-direct-doc-claims.log", [/^DOC_CLAIMS_OK /mu]],
      ["phase-06-f1-task20-doc-claims-test.log", [/tests 15/mu, /pass 15/mu, /fail 0/mu]],
    ])
  }
}

export async function requireTaskEvidence(file) {
  const name = file.split("/").at(-1)
  requireCanonicalTaskEvidence(file, name)
  const contract = await readContract(file)
  if (contract.result !== "PASS") {
    throw new ReviewError("evidence_not_pass", [file, contract.result])
  }
  const text = await readFile(file, "utf8")
  const info = await stat(file)
  const ageMs = Date.now() - info.mtimeMs
  if (ageMs < -MAX_FUTURE_EVIDENCE_MTIME_MS || ageMs > MAX_EVIDENCE_AGE_MS) {
    throw new ReviewError("task_evidence_stale", [file, `age_ms=${Math.trunc(ageMs)}`])
  }
  const markers = TASK_MARKERS.get(name)
  if (markers === undefined || !markers.every((marker) => marker.test(text))) {
    throw new ReviewError("task_evidence_untrusted", [file])
  }
  await requireTrustedSourceProvenance(file, name, text)
  if (name === "task-19-live-api.txt") requireTrustedLiveDbQueryHash(file, text)
  await requireTaskArtifactStructure(file, text)
  const trustedRunner = await assertTrustedTaskRunner(file, name, path.dirname(file))
  return [
    `task_evidence_pass file=${file} sha256=${contract.textHash} bytes=${contract.textLength} mtime=${info.mtime.toISOString()}`,
    trustedRunner,
  ]
    .filter((line) => line !== null)
    .join("\n")
}
