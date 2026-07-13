import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const ASSERT_SCRIPT = "scripts/qa/assert-no-prf-output-api.mjs"
const prfOutputSentinel = ["FORBIDDEN", "PRF", "OUTPUT", "SENTINEL"].join("_")

async function runAssert(args) {
  try {
    const result = await execFileAsync(process.execPath, [ASSERT_SCRIPT, ...args], {
      timeout: 10_000,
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

test("Given an HTTP transcript response contains PRF result material When asserted Then it rejects", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-api-http-leak-"))
  const transcript = join(dir, "task-19-live-api.txt")
  try {
    await writeFile(
      transcript,
      [
        "# forged live HTTP transcript",
        "transport_observable=curl_i_http_status_header_body_transcript",
        "http_wallet_init_body_redacted<<JSON",
        JSON.stringify({
          clientExtensionResults: {
            prf: {
              results: {
                first: prfOutputSentinel,
              },
            },
          },
        }),
        "JSON",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )

    const result = await runAssert(["--http-transcript", transcript])

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(result.output, /FORBIDDEN_API_FIELD/u)
    assert.match(result.output, /http_transcript/u)
    assert.doesNotMatch(result.output, /PRF_OUTPUT_API_OK/u)
    assert.doesNotMatch(result.output, new RegExp(prfOutputSentinel, "u"))
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given an HTTP transcript pads before PRF results When asserted Then it still rejects", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo18-api-http-padded-leak-"))
  const transcript = join(dir, "task-19-live-api.txt")
  try {
    await writeFile(
      transcript,
      [
        "# forged padded live HTTP transcript",
        "transport_observable=curl_i_http_status_header_body_transcript",
        "http_unlock_verify_body_redacted<<JSON",
        JSON.stringify({
          clientExtensionResults: {
            padding: "x".repeat(900),
            prf: {
              results: {
                first: prfOutputSentinel,
              },
            },
          },
        }),
        "JSON",
        "RESULT=PASS",
        "",
      ].join("\n"),
    )

    const result = await runAssert(["--http-transcript", transcript])

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(result.output, /FORBIDDEN_API_FIELD/u)
    assert.match(result.output, /clientExtensionResults\.prf\.results/u)
    assert.doesNotMatch(result.output, /PRF_OUTPUT_API_OK/u)
    assert.doesNotMatch(result.output, new RegExp(prfOutputSentinel, "u"))
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
