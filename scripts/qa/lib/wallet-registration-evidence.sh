evidence_line() {
  [ -n "$EVIDENCE" ] && printf '%s\n' "$1" >> "$EVIDENCE"
}

redact_json_file() {
  node --input-type=module - "$1" <<'NODE'
import { readFileSync } from "node:fs"
const forbidden = new Set([
  "accessToken",
  "d1EphemeralPublicKey",
  "d2EphemeralPublicKey",
  "encryptedBlobAad",
  "encryptedBlobNonce",
  "encryptedDekPayload",
  "encryptedDekPayloadAad",
  "encryptedDekPayloadHash",
  "encryptedDekPayloadNonce",
  "encryptedWalletBlob",
  "kdfSalt",
  "kek",
  "prfInput",
  "prfOutput",
  "recoverySecret",
  "seed",
  "token",
  "walletDEK",
  "walletPlaintext",
  "wrappedDEK",
  "wrappedDEKAad",
  "wrappedDEKNonce",
])
function redact(value) {
  if (value === null || typeof value !== "object") return value
  if (Array.isArray(value)) return value.map(redact)
  return Object.fromEntries(
    Object.entries(value)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, entry]) => [
        key,
        forbidden.has(key) ? "[REDACTED:forbidden-secret]" : redact(entry),
      ]),
  )
}
try {
  process.stdout.write(`${JSON.stringify(redact(JSON.parse(readFileSync(process.argv[2], "utf8"))), null, 2)}\n`)
} catch {
  process.stdout.write("[REDACTED:unparseable-json]\n")
}
NODE
}

json_value() {
  node --input-type=module - "$1" "$2" <<'NODE'
import { readFileSync } from "node:fs"
const data = JSON.parse(readFileSync(process.argv[2], "utf8"))
const path = process.argv[3].split(".")
let value = data
for (const key of path) value = value?.[key]
if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") process.exit(1)
process.stdout.write(String(value))
NODE
}

write_json() {
  NODE_PAYLOAD="$1" NODE_OUT="$2" node --input-type=module <<'NODE'
import { writeFileSync } from "node:fs"
writeFileSync(process.env.NODE_OUT, `${process.env.NODE_PAYLOAD}\n`)
NODE
}

protocol_user_id() {
  if [[ "$1" == user_* ]]; then
    printf '%s' "$1"
    return
  fi
  local safe
  safe="$(printf '%s' "$1" | LC_ALL=C tr -c 'A-Za-z0-9_-' '_')"
  printf 'user_%s' "$safe"
}

init_evidence() {
  mkdir -p "$(dirname "$EVIDENCE")"
  : > "$EVIDENCE"
  evidence_line "# Todo7 wallet registration QA"
  evidence_line "case=$CASE"
  evidence_line "port=$PORT"
  evidence_line "started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ -n "$FORBIDDEN_FIXTURE" ]; then
    evidence_line "forbidden_fixture_redacted<<JSON"
    redact_json_file "$FORBIDDEN_FIXTURE" >> "$EVIDENCE"
    evidence_line "JSON"
  fi
}
