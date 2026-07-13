import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const ASSERT_SCRIPT = "scripts/qa/assert-doc-claims.mjs"
const SERVER_RECOVERY_CLAIM = "scripts/qa/tests/fixtures/todo20-docs/server-recovery-claim.md"
const MISSING_REVOKE_ROLLBACK =
  "scripts/qa/tests/fixtures/todo20-docs/missing-revoke-rollback-limitation.md"

async function runDocClaims(args = []) {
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

async function copyCurrentDocs(root) {
  await mkdir(join(root, "docs"), { recursive: true })
  await cp("README.md", join(root, "README.md"))
  for (const file of [
    "security-model.md",
    "api.md",
    "native-prf.md",
    "recovery.md",
    "pairing.md",
    "operations.md",
  ]) {
    await cp(join("docs", file), join(root, "docs", file))
  }
}

function authModePattern(method, endpoint, mode) {
  const escaped = endpoint.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")
  return new RegExp(`(\\| \`${method}\` \\| \`${escaped}\` \\| )\`${mode}\``, "u")
}

async function replaceApiAuthMode(root, method, endpoint, fromMode, toMode) {
  const file = join(root, "docs", "api.md")
  const text = await readFile(file, "utf8")
  const pattern = authModePattern(method, endpoint, fromMode)
  assert.match(text, pattern)
  await writeFile(file, text.replace(pattern, `$1\`${toMode}\``))
}

test("Given current docs When claim checker runs Then required links and limitations pass", async () => {
  const result = await runDocClaims()

  assert.equal(result.exitCode, 0, result.output)
  assert.match(result.output, /DOC_CLAIMS_OK/u)
})

test("Given auth prose is paraphrased When auth mode tuples are preserved Then docs pass", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo20-auth-paraphrase-"))
  try {
    await copyCurrentDocs(dir)
    const file = join(dir, "docs", "api.md")
    const text = await readFile(file, "utf8")
    await writeFile(
      file,
      text
        .replace("requires an `Authorization: Bearer` session", "uses a bearer session token")
        .replace(
          "Development/test session issuance; not registered in production mode.",
          "Session issuance for dev and test deployments only.",
        ),
    )

    const result = await runDocClaims(["--root", dir])

    assert.equal(result.exitCode, 0, result.output)
    assert.match(result.output, /DOC_CLAIMS_OK/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given production bearer auth mode is negated When claim checker runs Then it fails", async (t) => {
  for (const [method, endpoint] of [
    ["GET", "/v1/auth/session"],
    ["POST", "/v1/wallets/:walletId/rotation/options"],
    ["POST", "/v1/wallets/:walletId/rotation/complete"],
  ]) {
    await t.test(`${method} ${endpoint}`, async () => {
      const dir = await mkdtemp(join(tmpdir(), "todo20-auth-bearer-negation-"))
      try {
        await copyCurrentDocs(dir)
        await replaceApiAuthMode(dir, method, endpoint, "bearer", "none")

        const result = await runDocClaims(["--root", dir])

        assert.notEqual(result.exitCode, 0, result.output)
        assert.match(result.output, /auth_contract_missing/u)
        assert.doesNotMatch(result.output, /DOC_CLAIMS_OK/u)
      } finally {
        await rm(dir, { recursive: true, force: true })
      }
    })
  }
})

test("Given dev session auth mode is negated When claim checker runs Then it fails", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo20-auth-dev-negation-"))
  try {
    await copyCurrentDocs(dir)
    await replaceApiAuthMode(dir, "POST", "/v1/dev/sessions", "none-dev-only", "bearer")

    const result = await runDocClaims(["--root", dir])

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(result.output, /auth_contract_missing/u)
    assert.doesNotMatch(result.output, /DOC_CLAIMS_OK/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given a server recovery claim outside limitations When claim checker runs Then it fails", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo20-server-recovery-"))
  try {
    await copyCurrentDocs(dir)
    await writeFile(join(dir, "docs", "recovery.md"), await readFile(SERVER_RECOVERY_CLAIM, "utf8"))

    const result = await runDocClaims(["--root", dir])

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(result.output, /forbidden_claim_outside_limitation/u)
    assert.doesNotMatch(result.output, /DOC_CLAIMS_OK/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given revoke and rollback limitation text is missing When claim checker runs Then it fails", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo20-missing-limitation-"))
  try {
    await copyCurrentDocs(dir)
    await writeFile(
      join(dir, "docs", "security-model.md"),
      await readFile(MISSING_REVOKE_ROLLBACK, "utf8"),
    )

    const result = await runDocClaims(["--root", dir])

    assert.notEqual(result.exitCode, 0, result.output)
    assert.match(result.output, /required_claim_missing/u)
    assert.doesNotMatch(result.output, /DOC_CLAIMS_OK/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given auth-session or rotation endpoint docs are missing When claim checker runs Then each endpoint fails independently", async (t) => {
  const cases = [
    ["docs/api.md", "GET", "/v1/auth/session"],
    ["docs/api.md", "POST", "/v1/wallets/:walletId/rotation/options"],
    ["docs/api.md", "POST", "/v1/wallets/:walletId/rotation/complete"],
    ["README.md", "POST", "/v1/wallets/:walletId/rotation/options"],
    ["README.md", "POST", "/v1/wallets/:walletId/rotation/complete"],
  ]

  for (const [file, method, endpoint] of cases) {
    await t.test(`${file} ${method} ${endpoint}`, async () => {
      const dir = await mkdtemp(join(tmpdir(), "todo20-missing-api-surface-"))
      try {
        await copyCurrentDocs(dir)
        const target = join(dir, file)
        const escaped = endpoint.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")
        const row = new RegExp(`\\| \`${method}\` \\| \`${escaped}\` \\|[^\\n]+\\n`, "u")
        await writeFile(target, (await readFile(target, "utf8")).replace(row, ""))

        const result = await runDocClaims(["--root", dir])

        assert.notEqual(result.exitCode, 0, result.output)
        assert.match(result.output, /api_endpoint_missing/u)
        assert.match(
          result.output,
          new RegExp(`detail=${file}\\ndetail=${method}\\ndetail=${escaped}`, "u"),
        )
        assert.doesNotMatch(result.output, /DOC_CLAIMS_OK/u)
      } finally {
        await rm(dir, { recursive: true, force: true })
      }
    })
  }
})
