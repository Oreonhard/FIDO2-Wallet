import { execFile } from "node:child_process"
import { readFile } from "node:fs/promises"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)
export const COMPLETE_SCRIPT = "scripts/qa/wallet-complete-flow.sh"

export async function runCompleteScript(args, options = {}) {
  try {
    const result = await execFileAsync("bash", [COMPLETE_SCRIPT, ...args], {
      env: { ...process.env, ...(options.env ?? {}) },
      timeout: options.timeout ?? 10_000,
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

export async function waitForFile(path, pattern) {
  const deadline = Date.now() + 5_000
  while (Date.now() < deadline) {
    try {
      if (pattern.test(await readFile(path, "utf8"))) return
    } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error
    }
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
  throw new Error(`timed out waiting for ${pattern}`)
}

export function waitForCompleteExit(child) {
  return new Promise((resolve) => {
    child.once("exit", (code, signal) => resolve(code ?? signal))
  })
}
