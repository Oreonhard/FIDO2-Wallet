#!/usr/bin/env node

import process from "node:process"

const GATES = {
  security: "SECURITY_QA_DEFERRED_PHASE_GATE",
  live: "LIVE_QA_DEFERRED_PHASE_GATE",
}

function parseGate(args) {
  if (args.length !== 2 || args[0] !== "--gate") {
    throw new Error("Usage: node scripts/qa/phase-gate.mjs --gate security|live")
  }
  const gate = args[1]
  if (gate !== "security" && gate !== "live") {
    throw new Error(`unknown gate: ${gate}`)
  }
  return gate
}

try {
  const gate = parseGate(process.argv.slice(2))
  process.stdout.write(`${GATES[gate]}\n`)
  process.exitCode = 1
} catch (error) {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(`ERROR ${message}\n`)
  process.exitCode = 2
}
