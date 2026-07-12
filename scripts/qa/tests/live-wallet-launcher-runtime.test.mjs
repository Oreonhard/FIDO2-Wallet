import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"

const LIFECYCLE_PAYLOAD_SHELL_HELPER = "scripts/qa/lib/live-wallet-lifecycle-payloads.sh"
const LIVE_SERVER_HELPER = "scripts/qa/lib/live-wallet-server.sh"
const LIVE_WALLET_FLOW_HELPER = "scripts/qa/lib/live-wallet-flow.sh"
const WALLET_REGISTRATION_LIFECYCLE_HELPER = "scripts/qa/lib/wallet-registration-lifecycle.sh"

test("Given live wallet launchers When TypeScript server modules are imported Then the repo Node runtime is explicit", async () => {
  const launcherSources = [
    await readFile(LIFECYCLE_PAYLOAD_SHELL_HELPER, "utf8"),
    await readFile(LIVE_SERVER_HELPER, "utf8"),
    await readFile(LIVE_WALLET_FLOW_HELPER, "utf8"),
    await readFile(WALLET_REGISTRATION_LIFECYCLE_HELPER, "utf8"),
  ].join("\n")

  assert.match(
    launcherSources,
    /pnpm exec -- node --experimental-strip-types --input-type=module <<'NODE'/u,
  )
  assert.doesNotMatch(
    launcherSources,
    /(^|[^A-Za-z0-9_-])node --input-type=module <<'NODE'[\s\S]*?apps\/server\/src/u,
  )
  assert.doesNotMatch(
    launcherSources,
    /(^|[^A-Za-z0-9_-])node "\$\{HELPER_DIR\}\/live-wallet-lifecycle-payloads\.mjs"/u,
  )
})

test("Given inherited NODE_OPTIONS When lifecycle launchers start Node children Then the launcher clears the inherited preload hooks", async () => {
  const lifecycleLauncherSource = await readFile(WALLET_REGISTRATION_LIFECYCLE_HELPER, "utf8")

  assert.match(
    lifecycleLauncherSource,
    /migrate_database\(\) \{[\s\S]*unset NODE_OPTIONS[\s\S]*pnpm exec -- node --experimental-strip-types --input-type=module/u,
  )
})
