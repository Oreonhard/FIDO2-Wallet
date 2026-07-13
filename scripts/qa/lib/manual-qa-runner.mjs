import { spawnSync } from "node:child_process"
import { mkdtemp, readFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import process from "node:process"
import { ReviewError, sha256 } from "../final-review-contract.mjs"
import { validateManualQaReceipt } from "./manual-qa-manifest.mjs"
import { assertManualQaReceiptMatchesFresh } from "./manual-qa-receipt-signature.mjs"

export async function runTrustedManualQaReceipt(storedText, storedRoot) {
  const root = await mkdtemp(path.join(tmpdir(), "todo18-manual-qa-"))
  try {
    const evidence = path.join(root, "task-18-security-qa.txt")
    const result = spawnSync(
      process.execPath,
      ["scripts/qa/manual-qa-receipt.mjs", "--root", root, "--evidence", evidence],
      { encoding: "utf8", env: process.env, timeout: 120_000 },
    )
    const status = result.status ?? 124
    if (status !== 0) {
      throw new ReviewError("manual_qa_runner_failed", [
        `exit=${status}`,
        `stdout_sha256=${sha256(result.stdout ?? "")}`,
        `stderr_sha256=${sha256(result.stderr ?? "")}`,
      ])
    }
    const text = await readFile(evidence, "utf8")
    await validateManualQaReceipt(text, root)
    const signature = await assertManualQaReceiptMatchesFresh(storedText, storedRoot, text, root)
    return [
      `trusted_manual_qa_runner=pass stdout_sha256=${sha256(result.stdout ?? "")}`,
      `trusted_manual_qa_receipt_sha256=${sha256(text)}`,
      `trusted_manual_qa_signature_sha256=${signature}`,
    ]
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}
