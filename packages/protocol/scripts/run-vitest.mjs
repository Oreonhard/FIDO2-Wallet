import { spawnSync } from "node:child_process"
import process from "node:process"

const rawArgs = process.argv.slice(2)
const forwardedArgs = rawArgs[0] === "--" ? rawArgs.slice(1) : rawArgs
const args =
  forwardedArgs.length === 2 && forwardedArgs[0] === "--run"
    ? ["run", forwardedArgs[1]]
    : forwardedArgs.length === 0
      ? ["run"]
      : forwardedArgs

const result = spawnSync("vitest", args, {
  stdio: "inherit",
  shell: process.platform === "win32",
})

if (result.error) throw result.error
process.exitCode = result.status ?? 1
