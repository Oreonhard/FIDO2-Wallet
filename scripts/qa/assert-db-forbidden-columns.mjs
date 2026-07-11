import { readdir, readFile, stat } from "node:fs/promises"
import path from "node:path"
import process from "node:process"

const FORBIDDEN = new Set([
  "prfoutput",
  "kek",
  "walletdek",
  "walletplaintext",
  "seed",
  "recoverysecret",
  "sharedsecret",
  "rawextensionresults",
])
const IDENTIFIER_PATTERN = /[A-Za-z][A-Za-z0-9_-]*/gu

function normalize(value) {
  return value.toLowerCase().replaceAll(/[^a-z0-9]/gu, "")
}

async function migrationFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true })
  const files = []
  for (const entry of entries) {
    const entryPath = path.join(directory, entry.name)
    if (entry.isDirectory()) files.push(...(await migrationFiles(entryPath)))
    if (entry.isFile() && /\.(?:js|mjs|ts|mts)$/u.test(entry.name)) files.push(entryPath)
  }
  return files.sort()
}

function forbiddenIdentifiers(source) {
  return [...source.matchAll(IDENTIFIER_PATTERN)]
    .map((match) => match[0])
    .filter((identifier) => FORBIDDEN.has(normalize(identifier)))
}

function parseArguments(argv) {
  const directory = argv[0]
  if (directory === undefined || directory.startsWith("--")) {
    throw new TypeError("migration directory is required")
  }
  let selfTest = false
  let injectedColumn
  for (let index = 1; index < argv.length; index += 1) {
    const argument = argv[index]
    if (argument === "--self-test") {
      selfTest = true
      continue
    }
    if (argument === "--inject-column") {
      injectedColumn = argv[index + 1]
      index += 1
      continue
    }
    throw new TypeError("unsupported argument")
  }
  if (injectedColumn !== undefined && !selfTest) {
    throw new TypeError("--inject-column requires --self-test")
  }
  if (selfTest && injectedColumn === undefined) {
    throw new TypeError("--self-test requires --inject-column")
  }
  return { directory, injectedColumn }
}

async function main() {
  const options = parseArguments(process.argv.slice(2))
  const directoryStat = await stat(options.directory)
  if (!directoryStat.isDirectory()) throw new TypeError("migration path must be a directory")

  const findings = []
  for (const file of await migrationFiles(options.directory)) {
    const identifiers = forbiddenIdentifiers(await readFile(file, "utf8"))
    if (identifiers.length > 0) findings.push({ file, identifiers })
  }
  if (options.injectedColumn !== undefined) {
    const identifiers = forbiddenIdentifiers(options.injectedColumn)
    if (identifiers.length > 0) findings.push({ file: "[self-test]", identifiers })
  }

  if (findings.length > 0) {
    for (const finding of findings) {
      process.stderr.write(
        `FORBIDDEN_DB_COLUMN file=${finding.file} count=${finding.identifiers.length}\n`,
      )
    }
    process.exitCode = 1
    return
  }
  process.stdout.write("DB_FORBIDDEN_COLUMNS_OK findings=0\n")
}

await main()
