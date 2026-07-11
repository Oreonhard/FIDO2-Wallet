import { stat } from "node:fs/promises"
import process from "node:process"

const VALUE_FLAGS = new Set(["--expect", "--inject-missing"])
const HELP = `Usage: node scripts/qa/assert-workspace-shape.mjs --expect PATH [--expect PATH...] [--inject-missing PATH]

Checks that every expected workspace path exists. --inject-missing may name one
expected path to force a RED failure without changing the workspace.
`

class CliError extends Error {
  constructor(message) {
    super(message)
    this.name = "CliError"
  }
}

function assertPathValue(flag, value) {
  if (value === undefined || value.startsWith("--")) {
    throw new CliError(`missing value for ${flag}`)
  }
  if (value.length === 0) {
    throw new CliError(`empty value for ${flag}`)
  }
  if (value.includes("\0")) {
    throw new CliError(`NUL byte is not allowed for ${flag}`)
  }
}

function parseArguments(argumentsToParse) {
  const expectedPaths = []
  let injectedMissingPath

  if (argumentsToParse.length === 1 && argumentsToParse[0] === "--help") {
    return { help: true, expectedPaths, injectedMissingPath }
  }

  for (let index = 0; index < argumentsToParse.length; index += 1) {
    const flag = argumentsToParse[index]
    if (!VALUE_FLAGS.has(flag)) {
      throw new CliError(`unknown flag: ${flag}`)
    }

    const value = argumentsToParse[index + 1]
    assertPathValue(flag, value)
    index += 1

    if (flag === "--expect") {
      expectedPaths.push(value)
      continue
    }
    if (injectedMissingPath !== undefined) {
      throw new CliError("--inject-missing may be specified once")
    }
    injectedMissingPath = value
  }

  if (expectedPaths.length === 0) {
    throw new CliError("at least one --expect path is required")
  }
  if (injectedMissingPath !== undefined && !expectedPaths.includes(injectedMissingPath)) {
    throw new CliError(`injected path is not expected: ${injectedMissingPath}`)
  }

  return { help: false, expectedPaths, injectedMissingPath }
}

async function pathExists(path) {
  try {
    await stat(path)
    return true
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") {
      return false
    }
    throw error
  }
}

async function main() {
  const options = parseArguments(process.argv.slice(2))
  if (options.help) {
    process.stdout.write(HELP)
    return
  }
  const missingPaths = []

  for (const path of options.expectedPaths) {
    const isInjected = path === options.injectedMissingPath
    if (isInjected || !(await pathExists(path))) {
      missingPaths.push(path)
    }
  }

  if (missingPaths.length > 0) {
    for (const path of missingPaths) {
      process.stderr.write(`MISSING required path: ${path}\n`)
    }
    process.exitCode = 1
    return
  }

  process.stdout.write(`APPROVED workspace shape (${options.expectedPaths.length} paths)\n`)
}

await main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(`ERROR ${message}\n`)
  process.exitCode = 2
})
