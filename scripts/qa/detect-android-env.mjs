#!/usr/bin/env node

import { access } from "node:fs/promises"
import { join } from "node:path"
import process from "node:process"

async function pathExists(path) {
  try {
    await access(path)
    return true
  } catch {
    return false
  }
}

async function main() {
  const forced = process.env["QA_ANDROID_AVAILABLE"]
  if (forced === "0") {
    process.stdout.write("ANDROID_DEVICE_UNAVAILABLE\n")
    return
  }
  if (forced === "1") {
    process.stdout.write("ANDROID_DEVICE_AVAILABLE source=env\n")
    return
  }

  const sdkRoot = process.env["ANDROID_HOME"] ?? process.env["ANDROID_SDK_ROOT"]
  if (sdkRoot === undefined || sdkRoot.length === 0) {
    process.stdout.write("ANDROID_DEVICE_UNAVAILABLE\n")
    return
  }

  const adbPath = join(sdkRoot, "platform-tools", "adb")
  const gradlePath = join(sdkRoot, "cmdline-tools")
  if ((await pathExists(adbPath)) && (await pathExists(gradlePath))) {
    process.stdout.write("ANDROID_DEVICE_AVAILABLE source=sdk\n")
    return
  }

  process.stdout.write("ANDROID_DEVICE_UNAVAILABLE\n")
}

await main()
