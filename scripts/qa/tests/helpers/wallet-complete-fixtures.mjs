import { chmod, mkdir, mkdtemp, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

export async function tempCompleteDir() {
  return mkdtemp(join(tmpdir(), "wallet-complete-flow-test-"))
}

export async function writeCompleteRuntime(bin, log) {
  await mkdir(bin, { recursive: true })
  const docker = join(bin, "docker")
  await writeFile(
    docker,
    `#!/bin/sh
printf '%s\\n' "docker $*" >> "${log}"
case "$1" in
  run) printf 'fake-container-id\\n' ;;
  exec)
    case "$*" in
      *pg_isready*) exit 0 ;;
      *information_schema.columns*) exit 0 ;;
      *RAW_FORBIDDEN_SENTINEL*) printf '0\\n' ;;
      *"from wallets"*)
        case "$*" in
          *"encrypted_blob is not null"*) if [ "$QA_MOCK_DB_STATE" = "happy" ]; then printf '1\\n'; else printf '0\\n'; fi ;;
          *"encrypted_blob is null"*) if [ "$QA_MOCK_DB_STATE" = "happy" ]; then printf '0\\n'; else printf '1\\n'; fi ;;
          *"case when encrypted_blob"*) if [ "$QA_MOCK_DB_STATE" = "happy" ]; then printf 'stored\\n'; else printf 'missing\\n'; fi ;;
          *) if [ "$QA_MOCK_DB_STATE" = "happy" ]; then printf 'active:1\\n'; else printf 'initializing:1\\n'; fi ;;
        esac
        ;;
      *"from wallet_key_wrappings"*)
        case "$*" in
          *) if [ "$QA_MOCK_DB_STATE" = "happy" ]; then printf '1\\n'; else printf '0\\n'; fi ;;
        esac
        ;;
    esac
    ;;
  rm) exit 0 ;;
  volume) exit 0 ;;
  *) exit 0 ;;
esac
`,
  )
  await chmod(docker, 0o755)
}

export async function writeWalletCompleteMockServer(path, mode = "happy") {
  await writeFile(
    path,
    `import http from "node:http"
const mode = ${JSON.stringify(mode)}
const port = Number(process.env.PORT)
const b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const one = "AA"
const nonce = "AAAAAAAAAAAAAAAA"
const state = { completeBody: undefined, registrationSeen: false }
function readJson(request) {
  return new Promise((resolve) => {
    let body = ""
    request.on("data", (chunk) => { body += chunk })
    request.on("end", () => resolve(body === "" ? {} : JSON.parse(body)))
  })
}
function send(response, status, body) {
  response.writeHead(status, { "content-type": "application/json" })
  response.end(JSON.stringify(body))
}
function hasForbidden(value) {
  if (value === null || typeof value !== "object") return false
  if (Array.isArray(value)) return value.some(hasForbidden)
  return Object.entries(value).some(([key, entry]) =>
    key === "walletDEK" || key === "prfOutput" || hasForbidden(entry))
}
http.createServer(async (request, response) => {
  const body = await readJson(request)
  if (request.url === "/v1/dev/sessions") return send(response, 201, { token: "secret-bearer" })
  if (request.url === "/v1/wallets/init") return send(response, 200, {
    walletId: "wallet_todo8", walletVersion: 1, serverRandom: b64,
    registrationOptions: {
      challenge: one, rp: { id: "wallet.example.test", name: "PRF Wallet" },
      user: { id: one, name: "opaque@example.test", displayName: "Wallet User" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }], timeout: 60000,
      attestation: "none", excludeCredentials: [],
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      extensions: { prf: {} },
    },
  })
  if (request.url === "/v1/webauthn/registration/verify") {
    state.registrationSeen = true
    return send(response, 200, {
      credentialId: body.registrationResponse?.id ?? "AAAAAAAAAAAAAAAAAAAAAA",
      registered: true,
      prfCapabilityStatus: "client_observed_enabled_unverified_by_server",
    })
  }
  if (request.url === "/v1/wallets/wallet_todo8/prf-self-test/options") {
    if (mode === "pending") return send(response, 404, { error: { code: "missing" } })
    return send(response, 200, {
      challenge: one, allowCredentials: [{ type: "public-key", id: body.credentialId ?? "AAAAAAAAAAAAAAAAAAAAAA" }],
      userVerification: "required",
      prfInputsByCredential: { [body.credentialId ?? "AAAAAAAAAAAAAAAAAAAAAA"]: { first: b64 } },
    })
  }
  if (request.url === "/v1/wallets/wallet_todo8/prf-self-test/verify") return send(response, 200, {
    verified: true, credentialId: body.credentialId,
  })
  if (request.url === "/v1/wallets/wallet_todo8/complete") {
    state.completeBody = body
    if (hasForbidden(body)) return send(response, 400, { error: { code: "forbidden_server_secret" } })
    return send(response, 200, { walletId: "wallet_todo8", created: true, walletVersion: 1 })
  }
  send(response, 404, { error: { code: "missing" } })
}).listen(port, "127.0.0.1")
`,
  )
}

export async function writeIdleCompleteServer(path) {
  await writeFile(path, "setInterval(() => {}, 1000)\n")
}
