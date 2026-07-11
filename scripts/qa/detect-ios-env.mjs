#!/usr/bin/env node

import { execFile } from "node:child_process"
import process from "node:process"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)

async function main() {
  const forced = process.env["QA_IOS_AVAILABLE"]
  if (forced === "0") {
    process.stdout.write("IOS_DEVICE_UNAVAILABLE\n")
    return
  }
  if (forced === "1") {
    process.stdout.write("IOS_DEVICE_AVAILABLE source=env\n")
    return
  }

  try {
    await execFileAsync("xcrun", ["simctl", "list", "devices", "available"], { timeout: 10_000 })
    process.stdout.write("IOS_DEVICE_AVAILABLE source=xcrun\n")
  } catch {
    process.stdout.write("IOS_DEVICE_UNAVAILABLE\n")
  }
}

await main()
