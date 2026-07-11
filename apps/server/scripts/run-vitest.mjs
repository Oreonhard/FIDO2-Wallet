import { spawnSync } from "node:child_process"
import process from "node:process"

const rawArgs = process.argv.slice(2)
const args = rawArgs[0] === "--" ? rawArgs.slice(1) : rawArgs
const result = spawnSync("vitest", ["run", ...args], {
  stdio: "inherit",
  shell: process.platform === "win32",
})

if (result.error) throw result.error
process.exitCode = result.status ?? 1
