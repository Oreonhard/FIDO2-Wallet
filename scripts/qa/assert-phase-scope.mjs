import { appendFile, mkdir } from "node:fs/promises"
import { dirname } from "node:path"
import process from "node:process"
import { CliError, parseArgs, validateFiles } from "./lib/phase-scope-contract.mjs"
import { runSelfTest } from "./lib/phase-scope-self-test.mjs"

const HELP = `Usage: node scripts/qa/assert-phase-scope.mjs --phase-plan PATH --ledger PATH [--deny-original-ids IDS] [--require-before IDS:ID] [--evidence PATH]

Use --self-test for deterministic temp-fixture tests. --inject-denied-id ID is
self-test-only and proves denied IDs fail without printing success text.
`

async function main() {
  const options = parseArgs(process.argv.slice(2))
  if (options.help) {
    process.stdout.write(HELP)
    return
  }
  if (options.selfTest) {
    await runSelfTest(options.injectDeniedId)
    return
  }
  const result = await validateFiles(options)
  if (options.evidence) {
    await mkdir(dirname(options.evidence), { recursive: true })
    await appendFile(
      options.evidence,
      `assert-phase-scope\nplan_ids=${[...result.planIds].join(",")}\nledger_records=${result.records.length}\nRESULT=PASS\nAPPROVED\n`,
    )
  }
  process.stdout.write(`APPROVED phase scope (${result.records.length} ledger records)\n`)
}

await main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(`ERROR ${message}\n`)
  process.exitCode = error instanceof CliError ? error.exitCode : 1
})
