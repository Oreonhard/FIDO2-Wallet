import { execFile } from "node:child_process"
import { chmod, readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
const BOUNDED_LIVE_WALLET_FILES = [
  "scripts/qa/live-wallet-api.sh",
  "scripts/qa/lib/live-wallet-flow.sh",
  "scripts/qa/lib/live-wallet-lifecycle.sh",
  "scripts/qa/lib/live-wallet-lifecycle-adversarial.sh",
  "scripts/qa/lib/live-wallet-lifecycle-material.mjs",
  "scripts/qa/lib/live-wallet-lifecycle-pairing.sh",
  "scripts/qa/lib/live-wallet-lifecycle-pairing-payloads.mjs",
  "scripts/qa/lib/live-wallet-lifecycle-payloads.sh",
  "scripts/qa/lib/live-wallet-lifecycle-recovery.sh",
  "scripts/qa/lib/live-wallet-lifecycle-revoked.sh",
  "scripts/qa/lib/live-wallet-lifecycle-rotation.sh",
  "scripts/qa/lib/live-wallet-server.sh",
  "scripts/qa/tests/helpers/live-wallet-api-material.mjs",
  "scripts/qa/lib/live-wallet-lifecycle-payloads.mjs",
]

export async function runShellScript(script, args, env = {}, timeout = 5_000) {
  try {
    const result = await execFileAsync("bash", [script, ...args], {
      env: { ...process.env, ...env },
      timeout,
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

export async function runNode(args) {
  try {
    const result = await execFileAsync("node", args, { timeout: 5_000 })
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

export function decodedLength(value) {
  return Buffer.from(value, "base64url").byteLength
}

export function collectMaterial(value, prefix = "", entries = []) {
  if (value === null || typeof value !== "object") return entries
  if (Array.isArray(value)) {
    value.forEach((entry, index) => {
      collectMaterial(entry, `${prefix}.${index}`, entries)
    })
    return entries
  }
  for (const [key, entry] of Object.entries(value)) {
    const path = prefix.length === 0 ? key : `${prefix}.${key}`
    if (
      typeof entry === "string" &&
      /(?:wrappedDEK|encrypted|Nonce|Aad|Hash|kdfSalt|EphemeralPublicKey)$/u.test(key)
    ) {
      entries.push([path, entry])
    }
    collectMaterial(entry, path, entries)
  }
  return entries
}

export async function readJson(path) {
  return JSON.parse(await readFile(path, "utf8"))
}

export async function installLiveWalletSupportedSeam(binDir, realPnpm) {
  await writeFile(
    join(binDir, "pnpm"),
    `#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "exec" ] && [ "\${2:-}" = "--" ] && [ "\${3:-}" = "node" ] && [[ " $* " == *" --input-type=module "* ]]; then
  if [ -n "\${PORT:-}" ]; then while true; do sleep 60; done; fi
  cat >/dev/null
  exit 0
fi
exec "${realPnpm}" "$@"
`,
  )
  await writeFile(
    join(binDir, "docker"),
    `#!/usr/bin/env bash
set -euo pipefail
case "\${1:-} \${2:-}" in
  "volume create") printf 'fake-volume\\n' ;;
  "volume rm"|"rm -f") exit 0 ;;
  "run --detach") printf 'fake-container\\n' ;;
  "exec "*)
    if [[ " $* " == *" pg_isready "* ]]; then exit 0; fi
    query="\${*: -1}"
    case "$query" in
      *"insert into users"*) exit 0 ;;
      *"status || ':' || wallet_version"*) printf 'active:1\\n' ;;
      *"case when encrypted_blob"*) printf 'stored\\n' ;;
      *"count(*) from wallets"*|*"count(*) from wallet_key_wrappings"*) printf '1\\n' ;;
      *) printf '1\\n' ;;
    esac ;;
  *) exit 0 ;;
esac
`,
  )
  await writeFile(
    join(binDir, "curl"),
    `#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -w|-H|--max-time|--data) shift 2 ;;
    -sS|-i) shift ;;
    *) url="$1"; shift ;;
  esac
done
status=200
body='{}'
case "$url" in
  */v1/dev/sessions) status=201; body='{"token":"dev_session_fake"}' ;;
  */v1/wallets/init) body='{"walletId":"wallet_live_test","walletVersion":1,"serverRandom":"server_random","registrationOptions":{"pubKeyCredParams":[{"type":"public-key","alg":-7}],"extensions":{"prf":{}},"user":{"id":"opaque_user_handle"}}}' ;;
  */v1/webauthn/registration/verify) body='{"credentialId":"credential_primary"}' ;;
  */prf-self-test/options) body='{"challenge":"challenge_one","prfInputsByCredential":{"credential_primary":{"first":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}' ;;
  */unlock/options) body='{"challenge":"challenge_two"}' ;;
  */unlock/verify) body='{"verified":true,"encryptedWalletBlob":"ciphertext","keyWrapping":{"wrappedDEK":"wrapped","credentialId":"credential_primary"}}' ;;
esac
if [ -n "$out" ]; then printf 'HTTP/1.1 %s OK\\r\\ncontent-type: application/json\\r\\n\\r\\n%s\\n' "$status" "$body" > "$out"; fi
printf '%s' "$status"
`,
  )
  await Promise.all(["pnpm", "docker", "curl"].map((name) => chmod(join(binDir, name), 0o755)))
  return { PATH: `${binDir}:${process.env.PATH}`, QA_CONTAINER_RUNTIME: "docker" }
}

export function pureLoc(source) {
  return source.split("\n").filter((line) => {
    const trimmed = line.trim()
    return trimmed.length > 0 && !trimmed.startsWith("#") && !trimmed.startsWith("//")
  }).length
}

export { BOUNDED_LIVE_WALLET_FILES }
