assert_init_body() {
  local file="$1"
  local user="$2"
  node --input-type=module - "$file" "$user" <<'NODE'
import { readFileSync } from "node:fs"
const data = JSON.parse(readFileSync(process.argv[2], "utf8"))
const user = process.argv[3]
const forbidden = ["prfOutput", "kek", "walletDEK", "walletPlaintext", "seed", "recoverySecret"]
const stack = [data]
while (stack.length > 0) {
  const value = stack.pop()
  if (value === null || typeof value !== "object") continue
  for (const [key, entry] of Object.entries(value)) {
    if (forbidden.includes(key)) throw new Error(`forbidden key ${key}`)
    stack.push(entry)
  }
}
if (typeof data.walletId !== "string" || data.walletId.length === 0) throw new Error("walletId")
if (data.walletVersion !== 1) throw new Error("walletVersion")
if (typeof data.serverRandom !== "string" || data.serverRandom.length === 0) throw new Error("serverRandom")
const options = data.registrationOptions
if (typeof options !== "object" || options === null) throw new Error("registrationOptions")
if (!Array.isArray(options.pubKeyCredParams) || options.pubKeyCredParams.length === 0) throw new Error("algorithms")
if (JSON.stringify(options.extensions?.prf) !== "{}") throw new Error("extensions.prf")
const handle = options.user?.id
if (typeof handle !== "string" || handle.length === 0 || handle === user || handle.includes("@")) throw new Error("opaque user handle")
NODE
  ASSERTIONS=$((ASSERTIONS + 1))
  evidence_line "ASSERT_OK init_body_shape opaque_handle algorithms prf_extension wallet_version forbidden_keys_absent"
}

write_init_request() {
  local output="$1"
  DEVICE_NAME="$2" NODE_OUT="$output" node --input-type=module <<'NODE'
import { writeFileSync } from "node:fs"
writeFileSync(process.env.NODE_OUT, `${JSON.stringify({
  purpose: "wallet_create",
  deviceName: process.env.DEVICE_NAME,
})}\n`)
NODE
}

write_cross_user_request() {
  local input="$1"
  local output="$2"
  local wallet_id="$3"
  WALLET_ID="$wallet_id" node --input-type=module - "$input" "$output" <<'NODE'
import { readFileSync, writeFileSync } from "node:fs"
function stripForbidden(value) {
  if (value === null || typeof value !== "object") return value
  if (Array.isArray(value)) return value.map(stripForbidden)
  return Object.fromEntries(
    Object.entries(value)
      .filter(([key]) => !["prfOutput", "kek", "walletDEK", "walletPlaintext", "seed", "recoverySecret"].includes(key))
      .map(([key, entry]) => [key, stripForbidden(entry)]),
  )
}
const data = stripForbidden(JSON.parse(readFileSync(process.argv[2], "utf8")))
data.walletId = process.env.WALLET_ID
if (data.registrationResponse?.clientExtensionResults?.prf !== undefined) {
  delete data.registrationResponse.clientExtensionResults.prf.results
}
writeFileSync(process.argv[3], `${JSON.stringify(data)}\n`)
NODE
}
