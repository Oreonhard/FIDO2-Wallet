#!/usr/bin/env node

import { readFile } from "node:fs/promises"
import process from "node:process"

const DEFAULT_AASA = "apps/server/public/.well-known/apple-app-site-association"
const DEFAULT_ASSETLINKS = "apps/server/public/.well-known/assetlinks.json"
const DEFAULT_SERVER_MAIN = "apps/server/src/main.ts"
const DEFAULT_IOS_SERVICE = "apps/ios/PRFWallet/PRFWalletCreateUnlockService.swift"
const EXPECTED_PRODUCTION_HOST = "wallet.example.com"
const EXPECTED_IOS_APP_ID = "9TKT2BJHQF.com.raonsecure.prfwallet"
const EXPECTED_ANDROID_PACKAGE = "com.raonsecure.prfwallet"
const EXPECTED_ANDROID_CERT =
  "D4:52:31:0B:98:4E:B2:65:68:9B:3E:49:E0:35:C5:32:0B:13:0A:72:78:0D:03:D4:6D:1E:10:70:41:02:8A:5D"
const EXPECTED_ANDROID_NAMESPACE = "android_app"
const REQUIRED_ANDROID_RELATION = "delegate_permission/common.get_login_creds"
const TEMPLATE_MARKERS = ["${", "TODO", "TBD", "REPLACE_", "YOUR_", "EXAMPLE_"]
const SHA256_CERT = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/u

function usage() {
  process.stdout.write(
    "Usage: node scripts/qa/assert-domain-binding.mjs [--prod] [--aasa PATH] [--assetlinks PATH] [--server-main PATH] [--ios-service PATH] [--host HOST]\n",
  )
}

function parseArgs(args) {
  const parsed = {
    prod: false,
    aasa: DEFAULT_AASA,
    assetlinks: DEFAULT_ASSETLINKS,
    serverMain: DEFAULT_SERVER_MAIN,
    iosService: DEFAULT_IOS_SERVICE,
    host: EXPECTED_PRODUCTION_HOST,
  }
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]
    if (arg === "--help") {
      usage()
      process.exit(0)
    }
    if (arg === "--prod") {
      parsed.prod = true
      continue
    }
    if (
      arg === "--aasa" ||
      arg === "--assetlinks" ||
      arg === "--server-main" ||
      arg === "--ios-service" ||
      arg === "--host"
    ) {
      const value = args[index + 1]
      if (value === undefined || value.length === 0 || value.startsWith("--")) {
        throw new Error(`INVALID_ARGUMENT missing value for ${arg}`)
      }
      if (arg === "--aasa") parsed.aasa = value
      if (arg === "--assetlinks") parsed.assetlinks = value
      if (arg === "--server-main") parsed.serverMain = value
      if (arg === "--ios-service") parsed.iosService = value
      if (arg === "--host") parsed.host = value
      index += 1
      continue
    }
    throw new Error(`INVALID_ARGUMENT unknown ${arg}`)
  }
  return parsed
}

async function readText(path, label) {
  try {
    return await readFile(path, "utf8")
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new Error(`MISSING_ARTIFACT ${label} path=${path} detail=${message}`)
  }
}

async function readJson(path, label) {
  const text = await readText(path, label)
  if (TEMPLATE_MARKERS.some((marker) => text.includes(marker))) {
    throw new Error(`TEMPLATE_RESIDUE ${label} path=${path}`)
  }
  try {
    return { json: JSON.parse(text), text }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    throw new Error(`MALFORMED_JSON ${label} path=${path} detail=${message}`)
  }
}

function stripSourceComments(source) {
  let output = ""
  let index = 0
  let state = "code"
  let quote = ""
  while (index < source.length) {
    const char = source[index]
    const next = source[index + 1]
    if (state === "line-comment") {
      if (char === "\n") {
        output += "\n"
        state = "code"
      }
      index += 1
      continue
    }
    if (state === "block-comment") {
      if (char === "*" && next === "/") {
        output += "  "
        index += 2
        state = "code"
      } else {
        output += char === "\n" ? "\n" : " "
        index += 1
      }
      continue
    }
    if (state === "string") {
      output += char
      if (char === "\\") {
        output += next ?? ""
        index += 2
        continue
      }
      if (char === quote) state = "code"
      index += 1
      continue
    }
    if (char === "/" && next === "/") {
      output += "  "
      index += 2
      state = "line-comment"
      continue
    }
    if (char === "/" && next === "*") {
      output += "  "
      index += 2
      state = "block-comment"
      continue
    }
    if (char === '"' || char === "'" || char === "`") {
      quote = char
      state = "string"
    }
    output += char
    index += 1
  }
  return output
}

function matchingBracket(source, openIndex, openChar, closeChar) {
  let depth = 0
  let state = "code"
  let quote = ""
  for (let index = openIndex; index < source.length; index += 1) {
    const char = source[index]
    const next = source[index + 1]
    if (state === "string") {
      if (char === "\\") {
        index += 1
        continue
      }
      if (char === quote) state = "code"
      continue
    }
    if (char === '"' || char === "'" || char === "`") {
      quote = char
      state = "string"
      continue
    }
    if (char === openChar) depth += 1
    if (char === closeChar) {
      depth -= 1
      if (depth === 0) return index
    }
    if (next === undefined) break
  }
  return -1
}

function stringLiterals(source) {
  return [...source.matchAll(/["']([^"'\\]*(?:\\.[^"'\\]*)*)["']/gu)].map((match) =>
    match[1].replace(/\\(["'\\])/gu, "$1"),
  )
}

function propertyArrayLiterals(objectSource, property) {
  const propertyMatch = new RegExp(`\\b${property}\\s*:\\s*\\[`, "u").exec(objectSource)
  if (propertyMatch === null) return []
  const openIndex = propertyMatch.index + propertyMatch[0].lastIndexOf("[")
  const closeIndex = matchingBracket(objectSource, openIndex, "[", "]")
  if (closeIndex < 0) return []
  return stringLiterals(objectSource.slice(openIndex + 1, closeIndex))
}

function isIdentifierChar(char) {
  return char !== undefined && /[$\p{ID_Continue}]/u.test(char)
}

function nextNonWhitespace(source, startIndex) {
  for (let index = startIndex; index < source.length; index += 1) {
    if (!/\s/u.test(source[index])) return index
  }
  return -1
}

function findCreateRpConfigObjectSource(source) {
  const target = "createRpConfig"
  let state = "code"
  let quote = ""
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index]
    if (state === "string") {
      if (char === "\\") {
        index += 1
        continue
      }
      if (char === quote) state = "code"
      continue
    }
    if (char === '"' || char === "'" || char === "`") {
      quote = char
      state = "string"
      continue
    }
    if (!source.startsWith(target, index)) continue
    if (isIdentifierChar(source[index - 1]) || isIdentifierChar(source[index + target.length])) {
      continue
    }

    const parenOpen = nextNonWhitespace(source, index + target.length)
    if (parenOpen < 0 || source[parenOpen] !== "(") continue
    const objectOpen = nextNonWhitespace(source, parenOpen + 1)
    if (objectOpen < 0 || source[objectOpen] !== "{") continue
    const objectClose = matchingBracket(source, objectOpen, "{", "}")
    if (objectClose < 0) return ""
    return source.slice(objectOpen + 1, objectClose)
  }
  return ""
}

function extractProductionServerBinding(source) {
  const cleaned = stripSourceComments(source)
  const objectSource = findCreateRpConfigObjectSource(cleaned)
  if (objectSource.length === 0) return { rpIds: [], origins: [] }
  return {
    rpIds: propertyArrayLiterals(objectSource, "rpIds"),
    origins: propertyArrayLiterals(objectSource, "origins"),
  }
}

function extractSwiftRpIdDefault(source) {
  const cleaned = stripSourceComments(source)
  const matches = [
    ...cleaned.matchAll(/\brpID\s*:\s*String\s*=\s*["']([^"'\\]*(?:\\.[^"'\\]*)*)["']/gu),
  ]
  return matches.map((match) => match[1].replace(/\\(["'\\])/gu, "$1"))
}

async function assertProductionHostBinding(args) {
  const host = args.host
  if (host !== EXPECTED_PRODUCTION_HOST) {
    throw new Error(`INVALID_PRODUCTION_HOST host=${host}`)
  }
  const serverMain = await readText(args.serverMain, "server-main")
  const iosService = await readText(args.iosService, "ios-service")
  const serverBinding = extractProductionServerBinding(serverMain)
  const iosRpIds = extractSwiftRpIdDefault(iosService)
  if (!serverBinding.rpIds.includes(host)) {
    throw new Error(`PRODUCTION_RP_MISMATCH source=server expected=${host}`)
  }
  if (!serverBinding.origins.includes(`https://${host}`)) {
    throw new Error(`PRODUCTION_ORIGIN_MISMATCH source=server expected=https://${host}`)
  }
  if (!iosRpIds.includes(host)) {
    throw new Error(`PRODUCTION_RP_MISMATCH source=ios expected=${host}`)
  }
}

function assertArray(value, marker) {
  if (!Array.isArray(value)) {
    throw new Error(`INVALID_DOMAIN_BINDING ${marker}`)
  }
  return value
}

function assertAasa(aasa) {
  const webcredentialsApps = assertArray(aasa?.webcredentials?.apps, "aasa.webcredentials.apps")
  if (!webcredentialsApps.includes(EXPECTED_IOS_APP_ID)) {
    throw new Error(`MISSING_IOS_APP_ID section=webcredentials app_id=${EXPECTED_IOS_APP_ID}`)
  }

  const details = assertArray(aasa?.applinks?.details, "aasa.applinks.details")
  const hasApplink = details.some((detail) => {
    const appIds = Array.isArray(detail?.appIDs) ? detail.appIDs : []
    return appIds.includes(EXPECTED_IOS_APP_ID)
  })
  if (!hasApplink) {
    throw new Error(`MISSING_IOS_APP_ID section=applinks app_id=${EXPECTED_IOS_APP_ID}`)
  }
}

function assertAssetlinks(assetlinks) {
  const entries = assertArray(assetlinks, "assetlinks.root")
  const packageMatches = entries.filter(
    (entry) => entry?.target?.package_name === EXPECTED_ANDROID_PACKAGE,
  )
  if (packageMatches.length === 0) {
    throw new Error(`MISSING_ANDROID_PACKAGE package=${EXPECTED_ANDROID_PACKAGE}`)
  }

  const validStatement = packageMatches.find((entry) => {
    const relations = Array.isArray(entry?.relation) ? entry.relation : []
    const fingerprints = Array.isArray(entry?.target?.sha256_cert_fingerprints)
      ? entry.target.sha256_cert_fingerprints
      : []
    return (
      entry?.target?.namespace === EXPECTED_ANDROID_NAMESPACE &&
      relations.includes(REQUIRED_ANDROID_RELATION) &&
      fingerprints.includes(EXPECTED_ANDROID_CERT) &&
      fingerprints.every(
        (fingerprint) => typeof fingerprint === "string" && SHA256_CERT.test(fingerprint),
      )
    )
  })
  if (validStatement !== undefined) {
    return
  }

  const namespaceMatches = packageMatches.filter(
    (entry) => entry?.target?.namespace === EXPECTED_ANDROID_NAMESPACE,
  )
  if (namespaceMatches.length === 0) {
    throw new Error(
      `INVALID_ANDROID_NAMESPACE namespace=${String(packageMatches[0]?.target?.namespace)}`,
    )
  }

  const relationMatches = namespaceMatches.filter((entry) => {
    const relations = assertArray(entry?.relation, "assetlinks.relation")
    return relations.includes(REQUIRED_ANDROID_RELATION)
  })
  if (relationMatches.length === 0) {
    throw new Error(`MISSING_ANDROID_RELATION relation=${REQUIRED_ANDROID_RELATION}`)
  }
  const fingerprints = assertArray(
    relationMatches[0]?.target?.sha256_cert_fingerprints,
    "assetlinks.target.sha256_cert_fingerprints",
  )
  if (!fingerprints.includes(EXPECTED_ANDROID_CERT)) {
    throw new Error(`MISSING_ANDROID_CERT cert=${EXPECTED_ANDROID_CERT}`)
  }
  for (const fingerprint of fingerprints) {
    if (typeof fingerprint !== "string" || !SHA256_CERT.test(fingerprint)) {
      throw new Error(`INVALID_ANDROID_CERT fingerprint=${String(fingerprint)}`)
    }
  }
}

async function main() {
  try {
    const args = parseArgs(process.argv.slice(2))
    const { json: aasa } = await readJson(args.aasa, "apple-app-site-association")
    const { json: assetlinks } = await readJson(args.assetlinks, "assetlinks")
    assertAasa(aasa)
    assertAssetlinks(assetlinks)
    if (args.prod) await assertProductionHostBinding(args)
    process.stdout.write(`DOMAIN_BINDING_APPROVED mode=${args.prod ? "prod" : "default"}\n`)
    if (args.prod) process.stdout.write(`production_host=${args.host}\n`)
    process.stdout.write(`ios_app_id=${EXPECTED_IOS_APP_ID}\n`)
    process.stdout.write(`android_package=${EXPECTED_ANDROID_PACKAGE}\n`)
    process.stdout.write(`android_cert=${EXPECTED_ANDROID_CERT}\n`)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    process.stderr.write(`${message}\n`)
    process.exitCode = message.startsWith("INVALID_ARGUMENT") ? 2 : 1
  }
}

await main()
