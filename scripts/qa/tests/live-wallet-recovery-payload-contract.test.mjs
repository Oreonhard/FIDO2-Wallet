import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const HELPER = "scripts/qa/lib/live-wallet-lifecycle-payloads.mjs"
const WALLET_ID = "wallet_contract_test"
const CONTRACT_ASSERTION = `
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import {
  createRecoveryKekMetadata,
  createRecoveryWrappingAad,
  encodeBytesToBase64Url,
} from "./packages/protocol/src/index.ts"
import { recoveryWrappingRow } from "./apps/server/src/services/dek-rotation-material.ts"
import { recoveryMaterial } from "./apps/server/src/services/recovery-key-wrapping.ts"

const RP_ID = "wallet.example.test"
const USER_ID = "user_todo8"
const WALLET_ID = "wallet_contract_test"
const PRIMARY_DEK_ID = "dek_todo8"
const recovery = JSON.parse(readFileSync(process.argv[1], "utf8"))
const rotation = JSON.parse(readFileSync(process.argv[2], "utf8"))

function expectedRecoveryFields(wrapping, { dekId, walletVersion }) {
  const metadata = createRecoveryKekMetadata({
    rpId: RP_ID,
    userId: USER_ID,
    walletId: WALLET_ID,
    wrappingVersion: wrapping.wrappingVersion,
  })
  const aad = createRecoveryWrappingAad({
    purpose: "wallet-recovery-dek-wrap",
    rp_id: RP_ID,
    user_id: USER_ID,
    wallet_id: WALLET_ID,
    recovery_key_id: wrapping.recoveryKeyId,
    recovery_method_type: wrapping.recoveryMethodType,
    wallet_version: walletVersion,
    wrapping_version: wrapping.wrappingVersion,
    wrapping_alg: wrapping.wrappingAlg,
    kdf_alg: wrapping.kdfAlg,
    kdf_salt_hash: metadata.kdfSalt,
    kdf_info_hash: metadata.kdfInfoHash,
    dek_id: dekId,
  })
  return { metadata, wrappedDEKAad: encodeBytesToBase64Url(aad.hash) }
}

function assertCanonicalRecoveryWrapping(wrapping, context) {
  const expected = expectedRecoveryFields(wrapping, context)

  assert.equal(wrapping.kdfSalt, expected.metadata.kdfSalt)
  assert.equal(wrapping.kdfInfo, expected.metadata.kdfInfo)
  assert.equal(wrapping.wrappedDEKAad, expected.wrappedDEKAad)
}

const rotatedRecovery = rotation.activeRecoveryWrappings[0]
assertCanonicalRecoveryWrapping(recovery, { dekId: PRIMARY_DEK_ID, walletVersion: 1 })
recoveryMaterial({ userId: USER_ID, walletId: WALLET_ID, rpId: RP_ID, request: recovery })
assertCanonicalRecoveryWrapping(rotatedRecovery, {
  dekId: rotation.dekId,
  walletVersion: rotation.walletVersion,
})
recoveryWrappingRow({
  userId: USER_ID,
  walletId: WALLET_ID,
  rpId: RP_ID,
  request: rotation,
  wrapping: rotatedRecovery,
  current: recovery,
})
`

async function readJson(path) {
  return JSON.parse(await readFile(path, "utf8"))
}

async function runTypeStrippedNode(args) {
  return execFileAsync("pnpm", ["exec", "--", "node", "--experimental-strip-types", ...args])
}

test("Given lifecycle recovery payloads When generated Then server recovery contracts accept canonical metadata", async () => {
  const dir = await mkdtemp(join(tmpdir(), "live-wallet-recovery-contract-"))
  try {
    const recoveryPath = join(dir, "recovery.json")
    const ledgerPath = join(dir, "material-ledger.json")
    const optionsPath = join(dir, "rotation-options.json")
    const rotationPath = join(dir, "rotation.json")

    await runTypeStrippedNode([HELPER, "recovery-wrapping", WALLET_ID, recoveryPath])
    const recovery = await readJson(recoveryPath)
    await writeFile(
      optionsPath,
      `${JSON.stringify({
        currentWalletVersion: 1,
        walletId: WALLET_ID,
        activeCredentials: [{ id: "credential_primary" }],
        recoveryWrappings: [recovery],
      })}\n`,
    )
    await runTypeStrippedNode([HELPER, "rotation-complete", optionsPath, rotationPath])
    await runTypeStrippedNode([
      HELPER,
      "assert-material",
      "recovery_wrapping",
      recoveryPath,
      ledgerPath,
    ])
    await runTypeStrippedNode([
      HELPER,
      "assert-material",
      "rotation_complete",
      rotationPath,
      ledgerPath,
    ])
    const result = await runTypeStrippedNode([
      "--input-type=module",
      "-e",
      CONTRACT_ASSERTION,
      recoveryPath,
      rotationPath,
    ])

    assert.equal(result.stderr, "")
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
