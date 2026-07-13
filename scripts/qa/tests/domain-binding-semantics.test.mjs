import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const ASSERT_SCRIPT = "scripts/qa/assert-domain-binding.mjs"
const IOS_APP_ID = "9TKT2BJHQF.com.raonsecure.prfwallet"
const ANDROID_PACKAGE = "com.raonsecure.prfwallet"
const ANDROID_CERT =
  "D4:52:31:0B:98:4E:B2:65:68:9B:3E:49:E0:35:C5:32:0B:13:0A:72:78:0D:03:D4:6D:1E:10:70:41:02:8A:5D"

async function runAssert(aasa, assetlinks) {
  try {
    const result = await execFileAsync(
      process.execPath,
      [ASSERT_SCRIPT, "--aasa", aasa, "--assetlinks", assetlinks, "--prod"],
      { timeout: 10_000 },
    )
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

async function writeAasa(dir) {
  const aasa = join(dir, "apple-app-site-association")
  await writeFile(
    aasa,
    `${JSON.stringify({
      webcredentials: { apps: [IOS_APP_ID] },
      applinks: { apps: [], details: [{ appIDs: [IOS_APP_ID] }] },
    })}\n`,
  )
  return aasa
}

async function writeAssetlinks(dir, overrides) {
  const assetlinks = join(dir, `${overrides.name}.json`)
  await writeFile(
    assetlinks,
    `${JSON.stringify([
      {
        relation: overrides.relation,
        target: {
          namespace: overrides.namespace,
          package_name: ANDROID_PACKAGE,
          sha256_cert_fingerprints: [ANDROID_CERT],
        },
      },
    ])}\n`,
  )
  return assetlinks
}

async function writeAssetlinksStatements(dir, name, statements) {
  const assetlinks = join(dir, `${name}.json`)
  await writeFile(assetlinks, `${JSON.stringify(statements)}\n`)
  return assetlinks
}

function androidStatement(relation, overrides = {}) {
  return {
    relation,
    target: {
      namespace: overrides.namespace ?? "android_app",
      package_name: overrides.packageName ?? ANDROID_PACKAGE,
      sha256_cert_fingerprints: overrides.fingerprints ?? [ANDROID_CERT],
    },
  }
}

test("Given assetlinks has a later valid android statement When asserted Then production approval succeeds", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-assetlinks-later-valid-"))
  try {
    const aasa = await writeAasa(dir)
    const assetlinks = await writeAssetlinksStatements(dir, "later-valid", [
      androidStatement(["delegate_permission/common.handle_all_urls"]),
      androidStatement(["delegate_permission/common.get_login_creds"]),
    ])

    const result = await runAssert(aasa, assetlinks)

    assert.equal(result.exitCode, 0)
    assert.match(result.output, /DOMAIN_BINDING_APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given assetlinks has a web namespace When asserted Then production approval is rejected", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-assetlinks-namespace-"))
  try {
    const aasa = await writeAasa(dir)
    const assetlinks = await writeAssetlinks(dir, {
      name: "wrong-namespace",
      namespace: "web",
      relation: [
        "delegate_permission/common.handle_all_urls",
        "delegate_permission/common.get_login_creds",
      ],
    })

    const result = await runAssert(aasa, assetlinks)

    assert.notEqual(result.exitCode, 0)
    assert.match(result.output, /INVALID_ANDROID_NAMESPACE/u)
    assert.doesNotMatch(result.output, /DOMAIN_BINDING_APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given assetlinks relation is empty When asserted Then production approval is rejected", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-assetlinks-empty-relation-"))
  try {
    const aasa = await writeAasa(dir)
    const assetlinks = await writeAssetlinks(dir, {
      name: "empty-relation",
      namespace: "android_app",
      relation: [],
    })

    const result = await runAssert(aasa, assetlinks)

    assert.notEqual(result.exitCode, 0)
    assert.match(result.output, /MISSING_ANDROID_RELATION/u)
    assert.doesNotMatch(result.output, /DOMAIN_BINDING_APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given assetlinks lacks get_login_creds When asserted Then handle_all_urls alone is rejected", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-assetlinks-missing-creds-"))
  try {
    const aasa = await writeAasa(dir)
    const assetlinks = await writeAssetlinks(dir, {
      name: "missing-creds",
      namespace: "android_app",
      relation: ["delegate_permission/common.handle_all_urls"],
    })

    const result = await runAssert(aasa, assetlinks)

    assert.notEqual(result.exitCode, 0)
    assert.match(
      result.output,
      /MISSING_ANDROID_RELATION relation=delegate_permission\/common\.get_login_creds/u,
    )
    assert.doesNotMatch(result.output, /DOMAIN_BINDING_APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
