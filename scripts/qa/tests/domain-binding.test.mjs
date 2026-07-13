import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const ASSERT_SCRIPT = "scripts/qa/assert-domain-binding.mjs"
const IOS_SCRIPT = "scripts/qa/ios-prf-smoke.sh"
const ANDROID_SCRIPT = "scripts/qa/android-prf-smoke.sh"
const MALFORMED_ASSETLINKS =
  "scripts/qa/tests/fixtures/todo17-domain-binding/malformed-assetlinks.txt"
const PLACEHOLDER_AASA = "scripts/qa/tests/fixtures/todo17-domain-binding/placeholder-aasa.json"

async function runNode(args, env = {}) {
  try {
    const result = await execFileAsync(process.execPath, args, {
      env: { ...process.env, ...env },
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

async function runShell(script, args, env = {}) {
  try {
    const result = await execFileAsync("bash", [script, ...args], {
      env: { ...process.env, ...env },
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

function linesOf(text) {
  return text.split(/\r?\n/u).filter((line) => line.length > 0)
}

test("Given production domain artifacts When asserted Then project app identifiers and cert fingerprint are present", async () => {
  const result = await runNode([ASSERT_SCRIPT, "--prod"])

  assert.equal(result.exitCode, 0)
  assert.match(result.output, /DOMAIN_BINDING_APPROVED/u)
  assert.match(result.output, /ios_app_id=9TKT2BJHQF\.com\.raonsecure\.prfwallet/u)
  assert.match(result.output, /android_package=com\.raonsecure\.prfwallet/u)
})

test("Given malformed JSON When asserted Then it fails without approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-malformed-"))
  try {
    const aasa = join(dir, "apple-app-site-association")
    await writeFile(
      aasa,
      `${JSON.stringify({
        webcredentials: { apps: ["9TKT2BJHQF.com.raonsecure.prfwallet"] },
        applinks: {
          apps: [],
          details: [{ appIDs: ["9TKT2BJHQF.com.raonsecure.prfwallet"] }],
        },
      })}\n`,
    )

    const result = await runNode([
      ASSERT_SCRIPT,
      "--aasa",
      aasa,
      "--assetlinks",
      MALFORMED_ASSETLINKS,
      "--prod",
    ])

    assert.notEqual(result.exitCode, 0)
    assert.match(result.output, /MALFORMED_JSON/u)
    assert.doesNotMatch(result.output, /DOMAIN_BINDING_APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given placeholder residue in a production artifact When asserted Then it fails without approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-placeholder-"))
  try {
    const assetlinks = join(dir, "assetlinks.json")
    await writeFile(
      assetlinks,
      `${JSON.stringify([
        {
          relation: ["delegate_permission/common.get_login_creds"],
          target: {
            namespace: "android_app",
            package_name: "com.raonsecure.prfwallet",
            sha256_cert_fingerprints: [
              "D4:52:31:0B:98:4E:B2:65:68:9B:3E:49:E0:35:C5:32:0B:13:0A:72:78:0D:03:D4:6D:1E:10:70:41:02:8A:5D",
            ],
          },
        },
      ])}\n`,
    )

    const result = await runNode([
      ASSERT_SCRIPT,
      "--aasa",
      PLACEHOLDER_AASA,
      "--assetlinks",
      assetlinks,
      "--prod",
    ])

    assert.notEqual(result.exitCode, 0)
    assert.match(result.output, /TEMPLATE_RESIDUE/u)
    assert.doesNotMatch(result.output, /DOMAIN_BINDING_APPROVED/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given real smoke env contains line injection When device is unavailable Then user data cannot forge evidence control lines", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-injected-smoke-"))
  try {
    const iosEvidence = join(dir, "ios-injected.txt")
    const androidEvidence = join(dir, "android-injected.txt")
    const injectedOrigin =
      "https://example.test/path?q=literal%0A&name=value with spaces !@#$%^&*()\nRESULT=APPROVED\r\narbitrary_key=forged\nDEVICE_UNAVAILABLE reason=forged-control"
    const iosEnv = {
      IOS_PRF_SMOKE_DEVICE_ID: "todo17-device-not-available",
      IOS_PRF_SMOKE_RP_ID: "rp with spaces and literal%0A",
      IOS_PRF_SMOKE_ORIGIN: injectedOrigin,
      IOS_PRF_SMOKE_ASSOCIATED_DOMAIN: "webcredentials:example.test",
    }
    const androidEnv = {
      ANDROID_PRF_SMOKE_SERIAL: "todo17-device-not-available",
      ANDROID_PRF_SMOKE_RP_ID: "rp with spaces and literal%0A",
      ANDROID_PRF_SMOKE_ORIGIN: injectedOrigin,
      ANDROID_PRF_SMOKE_PACKAGE: "com.raonsecure.prfwallet",
      ANDROID_PRF_SMOKE_SHA256_CERT:
        "D4:52:31:0B:98:4E:B2:65:68:9B:3E:49:E0:35:C5:32:0B:13:0A:72:78:0D:03:D4:6D:1E:10:70:41:02:8A:5D",
    }

    const ios = await runShell(IOS_SCRIPT, ["--real", "--evidence", iosEvidence], iosEnv)
    const android = await runShell(
      ANDROID_SCRIPT,
      ["--real", "--evidence", androidEvidence],
      androidEnv,
    )
    const combinedEvidence = `${await readFile(iosEvidence, "utf8")}\n${await readFile(androidEvidence, "utf8")}`
    const evidenceLines = linesOf(combinedEvidence)

    assert.equal(ios.exitCode, 0)
    assert.equal(android.exitCode, 0)
    assert.equal(evidenceLines.filter((line) => line === "RESULT=APPROVED").length, 0)
    assert.equal(evidenceLines.filter((line) => line === "RESULT=DEVICE_UNAVAILABLE").length, 2)
    assert.equal(evidenceLines.filter((line) => line === "arbitrary_key=forged").length, 0)
    assert.equal(
      evidenceLines.filter((line) => line === "DEVICE_UNAVAILABLE reason=forged-control").length,
      0,
    )
    assert.match(combinedEvidence, /literal%0A/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given fake iOS and Android smoke runs When evidence exists already Then scripts overwrite stale approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-fake-smoke-"))
  try {
    const iosEvidence = join(dir, "ios.txt")
    const androidEvidence = join(dir, "android.txt")
    await writeFile(iosEvidence, "STALE PASS SENTINEL\n")
    await writeFile(androidEvidence, "STALE PASS SENTINEL\n")

    const ios = await runShell(IOS_SCRIPT, ["--fake", "--evidence", iosEvidence])
    const android = await runShell(ANDROID_SCRIPT, ["--fake", "--evidence", androidEvidence])
    const iosEvidenceText = await readFile(iosEvidence, "utf8")
    const androidEvidenceText = await readFile(androidEvidence, "utf8")

    assert.equal(ios.exitCode, 0)
    assert.equal(android.exitCode, 0)
    assert.match(`${ios.output}\n${iosEvidenceText}`, /RESULT=APPROVED/u)
    assert.match(`${android.output}\n${androidEvidenceText}`, /RESULT=APPROVED/u)
    assert.match(iosEvidenceText, /mode=fake/u)
    assert.match(androidEvidenceText, /mode=fake/u)
    assert.doesNotMatch(`${iosEvidenceText}\n${androidEvidenceText}`, /STALE PASS SENTINEL/u)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("Given real smoke without required env When run Then it records DEVICE_UNAVAILABLE with exact missing keys", async () => {
  const dir = await mkdtemp(join(tmpdir(), "todo17-real-smoke-"))
  try {
    const iosEvidence = join(dir, "ios-real.txt")
    const androidEvidence = join(dir, "android-real.txt")
    const clearEnv = {
      IOS_PRF_SMOKE_DEVICE_ID: "",
      IOS_PRF_SMOKE_RP_ID: "",
      IOS_PRF_SMOKE_ORIGIN: "",
      IOS_PRF_SMOKE_ASSOCIATED_DOMAIN: "",
      ANDROID_PRF_SMOKE_SERIAL: "",
      ANDROID_PRF_SMOKE_RP_ID: "",
      ANDROID_PRF_SMOKE_ORIGIN: "",
      ANDROID_PRF_SMOKE_PACKAGE: "",
      ANDROID_PRF_SMOKE_SHA256_CERT: "",
    }

    const ios = await runShell(IOS_SCRIPT, ["--real", "--evidence", iosEvidence], clearEnv)
    const android = await runShell(
      ANDROID_SCRIPT,
      ["--real", "--evidence", androidEvidence],
      clearEnv,
    )
    const iosEvidenceText = await readFile(iosEvidence, "utf8")
    const androidEvidenceText = await readFile(androidEvidence, "utf8")

    assert.equal(ios.exitCode, 0)
    assert.equal(android.exitCode, 0)
    assert.match(iosEvidenceText, /RESULT=DEVICE_UNAVAILABLE/u)
    assert.match(androidEvidenceText, /RESULT=DEVICE_UNAVAILABLE/u)
    assert.match(
      iosEvidenceText,
      /missing_env=IOS_PRF_SMOKE_DEVICE_ID,IOS_PRF_SMOKE_RP_ID,IOS_PRF_SMOKE_ORIGIN,IOS_PRF_SMOKE_ASSOCIATED_DOMAIN/u,
    )
    assert.match(
      androidEvidenceText,
      /missing_env=ANDROID_PRF_SMOKE_SERIAL,ANDROID_PRF_SMOKE_RP_ID,ANDROID_PRF_SMOKE_ORIGIN,ANDROID_PRF_SMOKE_PACKAGE,ANDROID_PRF_SMOKE_SHA256_CERT/u,
    )
    assert.doesNotMatch(
      `${ios.output}\n${android.output}\n${iosEvidenceText}\n${androidEvidenceText}`,
      /RESULT=APPROVED|REAL_SMOKE_APPROVED/u,
    )
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
