import { spawnSync } from "node:child_process"
import { readFile, writeFile } from "node:fs/promises"
import path from "node:path"
import process from "node:process"
import { ReviewError, readContract, sha256 } from "./final-review-contract.mjs"
import { currentGitMetadata, requireTaskEvidence } from "./lib/final-review-provenance.mjs"
import { selfTest } from "./lib/final-review-self-test.mjs"
import { validateManualQaReceipt } from "./lib/manual-qa-manifest.mjs"
import { runTrustedManualQaReceipt } from "./lib/manual-qa-runner.mjs"

const EVIDENCE_ROOT = ".omo/evidence/fido2-prf-cloud-wallet"
const DEFAULT_PLAN = ".omo/plans/fido2-prf-cloud-wallet-phase-06-qa-docs.md"
const MASTER_PLAN = ".omo/plans/fido2-prf-cloud-wallet.md"
const LANES = new Set(["plan-compliance", "code-security", "manual-qa", "scope-fidelity", "all"])
const REQUIRED_EVIDENCE = [
  "task-17-platform-smoke.txt",
  "task-18-security-qa.txt",
  "task-19-live-api.txt",
  "task-20-docs.txt",
]
const PLAN_CONTRACTS = [
  {
    path: DEFAULT_PLAN,
    markers: [
      "fido2-prf-cloud-wallet-phase-06-qa-docs",
      ["- [ ] 18.", "- [x] 18."],
      "P06-F4. Scope fidelity",
    ],
  },
  {
    path: MASTER_PLAN,
    markers: [
      "- [ ] 18. Add secret-leak",
      "- [ ] 19. Add live API",
      "- [ ] 20. Add documentation",
      "## Final verification wave",
      "F4. Scope fidelity",
    ],
  },
]
async function requirePass(file) {
  const contract = await readContract(file)
  if (contract.result !== "PASS")
    throw new ReviewError("evidence_not_pass", [file, contract.result])
  return `evidence_pass file=${file} sha256=${contract.textHash} bytes=${contract.textLength}`
}
function runCommand(command, args, env = {}) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    env: { ...process.env, ...env },
    timeout: 20_000,
  })
  return {
    command: [command, ...args].join(" "),
    status: result.status ?? 124,
    stdout: result.stdout ?? "",
  }
}
function requireCommand(record, marker) {
  if (record.status !== 0) throw new ReviewError("command_failed", [record.command])
  if (marker !== undefined && !record.stdout.includes(marker)) {
    throw new ReviewError("command_receipt_missing", [record.command, marker])
  }
  return `command_pass command=${record.command} stdout_sha256=${sha256(record.stdout)}`
}
async function codeSecurity(options) {
  const secretEvidence = path.join(
    options.root,
    options.secretEvidence ?? "task-18-secret-scan.txt",
  )
  const dbEvidence = path.join(options.root, options.dbEvidence ?? "task-18-db-only-attacker.txt")
  const commands = [
    runCommand("./scripts/qa/secret-scan.sh", ["--evidence", secretEvidence]),
    runCommand("node", ["./scripts/qa/assert-no-prf-output-api.mjs"]),
    runCommand("./scripts/qa/db-only-attacker.sh", ["--evidence", dbEvidence]),
  ]
  const lines = [
    requireCommand(commands[0], "SECRET_SCAN_OK"),
    await requirePass(secretEvidence),
    requireCommand(commands[1], "PRF_OUTPUT_API_OK"),
    requireCommand(commands[2], "DB_ONLY_ATTACKER_OK"),
    await requirePass(dbEvidence),
  ]
  const negativeEvidence = path.join(
    options.root,
    options.negativeEvidence ?? "final-review-secret-negative.txt",
  )
  const negative = runCommand("./scripts/qa/secret-scan.sh", ["--evidence", negativeEvidence], {
    ULW_INJECT_FORBIDDEN_SECRET: "1",
  })
  if (negative.status === 0) throw new ReviewError("negative_secret_scan_passed")
  const negativeText = await readFile(negativeEvidence, "utf8")
  if (
    negativeText.includes("APPROVED") ||
    negativeText.includes(["ULW", "FORBIDDEN", "PRF", "OUTPUT", "SENTINEL"].join("_"))
  ) {
    throw new ReviewError("negative_secret_scan_leaked_or_approved")
  }
  const negativeContract = await readContract(negativeEvidence)
  if (negativeContract.result !== "REJECTED")
    throw new ReviewError("negative_secret_contract_missing")
  lines.push(`negative_secret_rejected sha256=${negativeContract.textHash}`)
  return lines
}
async function manualQa(options) {
  const file = path.join(options.root, "task-18-security-qa.txt")
  const line = await requirePass(file)
  const text = await readFile(file, "utf8")
  await validateManualQaReceipt(text, options.root)
  return [line, ...(await runTrustedManualQaReceipt(text, options.root))]
}
async function scopeFidelity(options) {
  const contract = PLAN_CONTRACTS.find(
    (candidate) => path.resolve(options.plan) === path.resolve(candidate.path),
  )
  if (contract === undefined) {
    throw new ReviewError("fake_or_wrong_phase_plan", [options.plan])
  }
  const plan = await readFile(options.plan, "utf8")
  const missing = contract.markers.filter((marker) =>
    Array.isArray(marker)
      ? !marker.some((alternative) => plan.includes(alternative))
      : !plan.includes(marker),
  )
  if (missing.length > 0) {
    throw new ReviewError("phase06_plan_contract_missing")
  }
  if (!path.resolve(options.evidence).startsWith(`${path.resolve(options.root)}${path.sep}`)) {
    throw new ReviewError("out_of_scope_evidence_path", [options.evidence])
  }
  const { readdir } = await import("node:fs/promises")
  const entries = await readdir(options.root).catch(() => [])
  const forbidden = entries.filter((file) => /^(?:task-2[12]-|phase-07-|f[1-4]-)/iu.test(file))
  if (forbidden.length > 0) throw new ReviewError("out_of_scope_evidence", forbidden)
  return [
    `plan=${options.plan}`,
    `plan_contract=${contract.path}`,
    `evidence_root=${options.root}`,
    "out_of_scope_evidence=0",
  ]
}
async function runLane(lane, options) {
  const lanes = ["plan-compliance", "manual-qa", "code-security", "scope-fidelity"]
  if (lane === "plan-compliance") {
    const lines = []
    for (const name of REQUIRED_EVIDENCE) {
      lines.push(await requireTaskEvidence(path.join(options.root, name)))
    }
    return lines
  }
  if (lane === "code-security") return codeSecurity(options)
  if (lane === "manual-qa") return manualQa(options)
  if (lane === "scope-fidelity") return scopeFidelity(options)
  if (lane === "all") {
    const lines = []
    for (const child of lanes) {
      const childOptions =
        child === "code-security"
          ? {
              ...options,
              dbEvidence: "final-review-all-db-only-attacker.txt",
              negativeEvidence: "final-review-all-secret-negative.txt",
              secretEvidence: "final-review-all-secret-scan.txt",
            }
          : options
      lines.push(`lane=${child}`)
      lines.push(...(await runLane(child, childOptions)))
    }
    return lines
  }
  throw new ReviewError("unsupported_lane", [lane])
}
async function writeResult(evidence, lane, result, lines = []) {
  const git = currentGitMetadata()
  await writeFile(
    evidence,
    `${["# Todo18 final review", `lane=${lane}`, `started_at=${new Date().toISOString()}`, `git_head=${git.head}`, `git_tree=${git.tree}`, `git_diff_sha256=${git.diffSha256}`, `git_dirty_file_count=${git.dirtyFileCount}`, `git_dirty_file_list_sha256=${git.dirtyFileListSha256}`, `git_untracked_content_sha256=${git.untrackedContentSha256}`, `command=${["node", "scripts/qa/final-review.mjs", ...process.argv.slice(2)].join(" ")}`, `node=${process.version}`, ...lines, result].join("\n")}\n`,
  )
}
function parseArgs(argv) {
  const options = { lane: "all", plan: DEFAULT_PLAN, selfTest: false, root: EVIDENCE_ROOT }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    if (arg === "--self-test") options.selfTest = true
    else if (arg === "--lane") options.lane = argv[++index]
    else if (arg === "--plan") options.plan = argv[++index]
    else if (arg === "--evidence") options.evidence = argv[++index]
    else if (arg === "--root") options.root = argv[++index]
    else if (arg === "--help") {
      process.stdout.write(
        "Usage: node scripts/qa/final-review.mjs [--self-test] [--lane LANE] [--plan PATH] [--root PATH] [--evidence PATH]\n",
      )
      process.exit(0)
    } else throw new ReviewError("unsupported_argument", [arg])
  }
  if (!LANES.has(options.lane)) throw new ReviewError("unsupported_lane", [options.lane])
  options.evidence ??= path.join(options.root, `final-review-${options.lane}.md`)
  return options
}
async function execute(options) {
  await writeResult(options.evidence, options.lane, "RESULT=RUNNING")
  try {
    const lines = await runLane(options.lane, options)
    await writeResult(options.evidence, options.lane, "RESULT=PASS", [...lines, "APPROVED"])
    process.stdout.write(`APPROVED lane=${options.lane} evidence=${options.evidence}\n`)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    const details = error instanceof ReviewError ? error.details : []
    await writeResult(options.evidence, options.lane, "RESULT=REJECTED", [
      `error=${message}`,
      ...details.map((detail) => `detail=${detail}`),
    ])
    throw error
  }
}
const options = parseArgs(process.argv.slice(2))
if (options.selfTest)
  await selfTest({ execute, defaultPlan: DEFAULT_PLAN, masterPlan: MASTER_PLAN })
else {
  await execute(options).catch((error) => {
    const message = error instanceof Error ? error.message : String(error)
    process.stderr.write(`ERROR ${message}\n`)
    process.exitCode = error instanceof ReviewError ? 1 : 2
  })
}
