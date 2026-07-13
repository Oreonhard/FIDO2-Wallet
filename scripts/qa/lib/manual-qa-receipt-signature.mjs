import { readFile } from "node:fs/promises"
import path from "node:path"
import { ReviewError, sha256 } from "../final-review-contract.mjs"
import { validateManualQaReceipt } from "./manual-qa-manifest.mjs"

const DEFAULT_EVIDENCE_ROOT = ".omo/evidence/fido2-prf-cloud-wallet"

function jsonLines(text, prefix, reason) {
  return text
    .split(/\r?\n/u)
    .filter((line) => line.startsWith(prefix))
    .map((line) => {
      try {
        return JSON.parse(line.slice(prefix.length))
      } catch {
        throw new ReviewError(reason)
      }
    })
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")
}

function rootVariants(root) {
  const resolved = path.resolve(root)
  return [...new Set([resolved, root])]
    .filter((value) => value.length > 1)
    .sort((left, right) => right.length - left.length)
}

function normalizeText(value, root) {
  let normalized = String(value)
  for (const variant of rootVariants(root)) {
    normalized = normalized.replace(new RegExp(escapeRegExp(variant), "gu"), "<root>")
  }
  normalized = normalized.replace(new RegExp(escapeRegExp(DEFAULT_EVIDENCE_ROOT), "gu"), "<root>")
  normalized = normalized.replace(
    /(?:[A-Za-z]:)?[\\/][^\s"']*todo18-final-review-[^/\\\s"']+[\\/]evidence[\\/]review\.md/gu,
    "<final-review-self-test>/evidence/review.md",
  )
  normalized = normalized.replace(
    /(?:[A-Za-z]:)?[\\/][^\s"',]*todo18-secret-scan-[^/\\\s"',]+/gu,
    "<secret-scan-injected-root>",
  )
  normalized = normalized.replace(/^started_at=.+$/gmu, "started_at=<timestamp>")
  return normalized
}

function normalizeArgv(argv, root) {
  if (!Array.isArray(argv)) throw new ReviewError("manual_qa_command_unexpected")
  return argv.map((item) => normalizeText(item, root))
}

async function commandSignature(record, root) {
  const stdout = normalizeText(record.stdout ?? "", root)
  const stderr = normalizeText(record.stderr ?? "", root)
  let evidence = normalizeText(await readFile(record.evidence, "utf8"), root)
  evidence = evidence.replace(/^stdout_sha256=[a-f0-9]{64}$/gmu, `stdout_sha256=${sha256(stdout)}`)
  evidence = evidence.replace(/^stderr_sha256=[a-f0-9]{64}$/gmu, `stderr_sha256=${sha256(stderr)}`)
  return {
    id: record.id,
    argv: normalizeArgv(record.argv, root),
    env: record.env ?? {},
    expected_exit: record.expected_exit,
    expected_result: record.expected_result,
    exit_code: record.exit_code,
    stdout_sha256: sha256(stdout),
    stderr_sha256: sha256(stderr),
    stdout,
    stderr,
    evidence_name: path.basename(record.evidence),
    evidence_sha256: sha256(evidence),
    evidence_text: evidence,
    evidence_result: record.evidence_result,
    result: record.result,
  }
}

export async function manualQaReceiptSignature(text, root) {
  await validateManualQaReceipt(text, root)
  const commands = await Promise.all(
    jsonLines(text, "command=", "manual_qa_command_record_malformed").map((record) =>
      commandSignature(record, root),
    ),
  )
  commands.sort((left, right) => left.id.localeCompare(right.id))
  const byId = new Map(commands.map((command) => [command.id, command]))
  const classes = jsonLines(text, "class=", "manual_qa_adversarial_class_malformed")
    .map((record) => ({
      name: record.name,
      result: record.result,
      command_id: record.command_id,
      evidence_sha256: byId.get(record.command_id)?.evidence_sha256,
    }))
    .sort((left, right) => left.name.localeCompare(right.name))
  return JSON.stringify({ commands, classes, result: "PASS" })
}

export async function assertManualQaReceiptMatchesFresh(
  storedText,
  storedRoot,
  freshText,
  freshRoot,
) {
  const stored = await manualQaReceiptSignature(storedText, storedRoot)
  const fresh = await manualQaReceiptSignature(freshText, freshRoot)
  if (stored !== fresh) {
    throw new ReviewError("manual_qa_receipt_not_trusted_runner_output", [
      `stored_signature_sha256=${sha256(stored)}`,
      `fresh_signature_sha256=${sha256(fresh)}`,
    ])
  }
  return sha256(fresh)
}
