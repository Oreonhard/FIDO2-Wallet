import { execFile } from "node:child_process"
import { readFile } from "node:fs/promises"
import { promisify } from "node:util"

const execFileAsync = promisify(execFile)

export async function runNode(args) {
  try {
    const result = await execFileAsync("node", args, { timeout: 5_000 })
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

export function decodedLength(value) {
  return Buffer.from(value, "base64url").byteLength
}

export function collectMaterial(value, prefix = "", entries = []) {
  if (value === null || typeof value !== "object") return entries
  if (Array.isArray(value)) {
    value.forEach((entry, index) => {
      collectMaterial(entry, `${prefix}.${index}`, entries)
    })
    return entries
  }
  for (const [key, entry] of Object.entries(value)) {
    const path = prefix.length === 0 ? key : `${prefix}.${key}`
    if (
      typeof entry === "string" &&
      /(?:wrappedDEK|encrypted|Nonce|Aad|Hash|kdfSalt|EphemeralPublicKey)$/u.test(key)
    ) {
      entries.push([path, entry])
    }
    collectMaterial(entry, path, entries)
  }
  return entries
}

export async function readJson(path) {
  return JSON.parse(await readFile(path, "utf8"))
}

export function pureLoc(source) {
  return source.split("\n").filter((line) => {
    const trimmed = line.trim()
    return trimmed.length > 0 && !trimmed.startsWith("#") && !trimmed.startsWith("//")
  }).length
}
