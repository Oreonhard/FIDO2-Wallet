#!/usr/bin/env node

import { execFile } from "node:child_process"
import process from "node:process"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)

async function probeBinary(name) {
  try {
    const result = await execFileAsync(name, ["--version"], { timeout: 5_000 })
    return result.stdout.trim() || result.stderr.trim() || "version-unreported"
  } catch {
    return undefined
  }
}

async function main() {
  const forced = process.env["QA_CONTAINER_RUNTIME"]
  if (forced === "unavailable") {
    process.stdout.write("CONTAINER_RUNTIME_UNAVAILABLE\n")
    return
  }
  if (forced === "docker" || forced === "podman") {
    process.stdout.write(`CONTAINER_RUNTIME_AVAILABLE name=${forced}\n`)
    return
  }

  for (const name of ["docker", "podman"]) {
    const version = await probeBinary(name)
    if (version !== undefined) {
      process.stdout.write(`CONTAINER_RUNTIME_AVAILABLE name=${name} version=${version}\n`)
      return
    }
  }

  process.stdout.write("CONTAINER_RUNTIME_UNAVAILABLE\n")
}

await main()
