import { createHash } from "node:crypto"
import { readFile, stat } from "node:fs/promises"

const VALID_RESULTS = new Set(["PASS", "REJECTED"])

export class ReviewError extends Error {
  constructor(message, details = []) {
    super(message)
    this.details = details
  }
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex")
}

async function nonEmpty(file) {
  try {
    return (await stat(file)).size > 0
  } catch {
    return false
  }
}

export async function readContract(file) {
  if (!(await nonEmpty(file))) throw new ReviewError("missing_evidence", [file])
  const text = await readFile(file, "utf8")
  const resultLines = text.split(/\r?\n/u).filter((line) => /^\s*RESULT\b/u.test(line))
  if (resultLines.length !== 1) throw new ReviewError("malformed_evidence_contract", [file])
  const resultLine = resultLines[0]
  if (!/^RESULT=(?:PASS|REJECTED)$/u.test(resultLine)) {
    throw new ReviewError("malformed_evidence_contract", [file])
  }
  const result = resultLine.slice("RESULT=".length)
  if (!VALID_RESULTS.has(result)) throw new ReviewError("malformed_evidence_contract", [file])
  if (text.includes("APPROVED") && result !== "PASS") {
    throw new ReviewError("untrusted_approval_marker", [file])
  }
  return { result, textHash: sha256(text), textLength: text.length }
}
