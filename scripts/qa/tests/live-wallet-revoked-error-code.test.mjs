import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)

async function runRevokedCodeAssertion(dir, name, code) {
  const body = join(dir, `${name}.json`)
  const evidence = join(dir, `${name}.txt`)
  const runner = join(dir, "assert-revoked-code.sh")
  await writeFile(body, `${JSON.stringify({ error: { code } })}\n`)
  await writeFile(
    runner,
    'set -euo pipefail\nEVIDENCE="$1"\nBODY="$2"\nASSERTIONS=0\nFAILED=0\nsource scripts/qa/lib/wallet-registration-evidence.sh\nsource scripts/qa/lib/live-wallet-lifecycle-revoked.sh\nassert_revoked_verify_error_code "$BODY"\n',
  )
  const exitCode = await execFileAsync("bash", [runner, evidence, body]).then(
    () => 0,
    () => 1,
  )
  return { evidence, exitCode }
}

test("Given revoked verify body assertion When 403 error code differs Then shell helper rejects it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "live-wallet-api-revoked-error-"))
  try {
    const accepted = await runRevokedCodeAssertion(dir, "accepted", "credential_revoked")
    const rejected = await runRevokedCodeAssertion(dir, "rejected", "forbidden")

    assert.equal(accepted.exitCode, 0)
    assert.match(
      await readFile(accepted.evidence, "utf8"),
      /ASSERT_OK revoked_credential_verify_error_code/u,
    )
    assert.notEqual(rejected.exitCode, 0)
    assert.match(
      await readFile(rejected.evidence, "utf8"),
      /ASSERT_FAIL revoked_credential_verify_error_code/u,
    )
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
