import { chmod, mkdir, mkdtemp, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

export async function tempDir() {
  return mkdtemp(join(tmpdir(), "wallet-registration-flow-test-"))
}

export async function makeForbiddenFixture(path) {
  await mkdir(join(path, "fixtures"), { recursive: true })
  const fixture = join(path, "fixtures", "forbidden-prf-registration.json")
  const forbiddenPrfOutput = ["RAW", "FORBIDDEN", "SENTINEL"].join("_")
  await writeFile(
    fixture,
    JSON.stringify({
      walletId: "wallet_forbidden_test",
      deviceName: "iPhone 16 Pro",
      registrationResponse: { prfOutput: forbiddenPrfOutput },
      clientObservedPrfEnabled: true,
    }),
  )
  return fixture
}

export async function writeFakeRuntime(bin, log) {
  const docker = join(bin, "docker")
  await writeFile(
    docker,
    `#!/bin/sh
printf '%s\\n' "docker $*" >> "${log}"
case "$1" in
  --version) printf 'Docker fake\\n' ;;
  run) printf 'fake-container-id\\n' ;;
  exec) exit 0 ;;
  rm) exit 0 ;;
  volume) exit 0 ;;
  *) exit 0 ;;
esac
`,
  )
  await chmod(docker, 0o755)
}

export async function writeIdleServer(path) {
  await writeFile(path, "setInterval(() => {}, 1000)\n")
}

export async function writeZeroAssertionServer(path) {
  await writeFile(
    path,
    `import http from "node:http"
const port = Number(process.env.PORT)
http.createServer((request, response) => {
  if (request.url === "/v1/dev/sessions") {
    response.writeHead(201, { "content-type": "application/json" })
    response.end(JSON.stringify({ token: "secret-bearer", userId: "test-user-1" }))
    return
  }
  response.writeHead(404, { "content-type": "application/json" })
  response.end(JSON.stringify({ error: { code: "missing" } }))
}).listen(port, "127.0.0.1")
`,
  )
}
