cleanup() {
  local code=$?
  trap - EXIT INT TERM
  if [ "$INTERRUPTED" -eq 1 ]; then
    evidence_line "INTERRUPTED signal_cleanup=started"
  fi
  if [ -n "$SERVER_PID" ]; then
    if [ "$FAILED" -ne 0 ] && [ -n "$TMP_DIR" ] && [ -f "${TMP_DIR}/server.log" ]; then
      evidence_line "server_log_on_failure<<LOG"
      sed 's/dev_session_[A-Za-z0-9_-]*/[REDACTED:bearer]/g' "${TMP_DIR}/server.log" >> "$EVIDENCE" || true
      evidence_line "LOG"
    fi
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" >/dev/null 2>&1 || true
    evidence_line "cleanup_server_pid=$SERVER_PID"
  fi
  if [ -n "$CONTAINER_NAME" ] && [ -n "$RUNTIME" ]; then
    "$RUNTIME" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
    evidence_line "cleanup_container=$CONTAINER_NAME"
  fi
  if [ -n "$VOLUME_NAME" ] && [ -n "$RUNTIME" ]; then
    "$RUNTIME" volume rm "$VOLUME_NAME" >/dev/null 2>&1 || true
    evidence_line "cleanup_volume=$VOLUME_NAME"
  fi
  if [ -n "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
    evidence_line "cleanup_temp=$TMP_DIR"
  fi
  if valid_port "${PORT:-0}" && [ -z "$(lsof -ti :"$PORT" 2>/dev/null || true)" ]; then
    evidence_line "cleanup_port_${PORT}=empty"
  fi
  evidence_line "HTTP_TOTAL=$HTTP_TOTAL HTTP_200=$HTTP_200 HTTP_201=$HTTP_201 HTTP_400=$HTTP_400 HTTP_403=$HTTP_403 HTTP_404=$HTTP_404 HTTP_409=${HTTP_409:-0}"
  evidence_line "ASSERTIONS_TOTAL=$ASSERTIONS"
  if [ "$code" -eq 0 ] && [ "$FAILED" -eq 0 ] && [ "$INTERRUPTED" -eq 0 ]; then
    evidence_line "APPROVED"
  fi
  if [ "$INTERRUPTED" -eq 1 ]; then
    exit 130
  fi
  exit "$code"
}

on_signal() {
  INTERRUPTED=1
  FAILED=1
  exit 130
}

detect_runtime() {
  if [ "${QA_CONTAINER_RUNTIME:-}" = "unavailable" ]; then
    fail "CONTAINER_RUNTIME_UNAVAILABLE"
    return 1
  fi
  if [ "${QA_CONTAINER_RUNTIME:-}" = "docker" ] || [ "${QA_CONTAINER_RUNTIME:-}" = "podman" ]; then
    RUNTIME="$QA_CONTAINER_RUNTIME"
  elif command -v docker >/dev/null 2>&1; then
    RUNTIME="docker"
  elif command -v podman >/dev/null 2>&1; then
    RUNTIME="podman"
  else
    fail "CONTAINER_RUNTIME_UNAVAILABLE"
    return 1
  fi
  evidence_line "container_runtime=$RUNTIME"
}

choose_db_port() {
  local candidate
  candidate=$((45432 + ($$ % 1000)))
  while [ -n "$(lsof -ti :"$candidate" 2>/dev/null || true)" ]; do
    candidate=$((candidate + 1))
  done
  DB_PORT="$candidate"
}

start_postgres() {
  detect_runtime
  choose_db_port
  local prefix="${QA_FLOW_RESOURCE_PREFIX:-todo7-wallet-registration}"
  CONTAINER_NAME="${prefix}-$$"
  VOLUME_NAME="${prefix}-$$"
  "$RUNTIME" volume create "$VOLUME_NAME" >/dev/null
  "$RUNTIME" run --detach --name "$CONTAINER_NAME" \
    -e POSTGRES_DB=prf_wallet_test \
    -e POSTGRES_USER=prf_wallet_test \
    -e POSTGRES_PASSWORD=prf_wallet_test \
    -p "127.0.0.1:${DB_PORT}:5432" \
    -v "${VOLUME_NAME}:/var/lib/postgresql/data" \
    postgres:16 >/dev/null
  evidence_line "postgres_container=$CONTAINER_NAME image=postgres:16 host_port=$DB_PORT volume=$VOLUME_NAME"
  local deadline=$((SECONDS + 45))
  until "$RUNTIME" exec "$CONTAINER_NAME" pg_isready -U prf_wallet_test -d prf_wallet_test >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || { fail "POSTGRES_READY_TIMEOUT"; return 1; }
    sleep 1
  done
  evidence_line "postgres_ready=1"
}

migrate_database() {
  if [ "${NODE_OPTIONS+x}" = "x" ]; then
    unset NODE_OPTIONS
    evidence_line "node_options=sanitized_inherited"
  fi
  [ "${QA_WALLET_REGISTRATION_SKIP_MIGRATIONS:-${QA_WALLET_COMPLETE_SKIP_MIGRATIONS:-0}}" = "1" ] && {
    evidence_line "database_migrations=skipped_test_hook"
    return 0
  }
  local attempt output
  attempt=1
  while [ "$attempt" -le 5 ]; do
    if output="$(DATABASE_URL="postgresql://prf_wallet_test:prf_wallet_test@127.0.0.1:${DB_PORT}/prf_wallet_test" \
      pnpm exec -- node --experimental-strip-types --input-type=module <<'NODE' 2>&1
import { createDatabase } from "./apps/server/src/db/database.ts"
import { migrateToLatest } from "./apps/server/src/db/migrator.ts"
const database = createDatabase({ connectionString: process.env.DATABASE_URL })
try {
  await migrateToLatest(database)
} finally {
  await database.destroy()
}
NODE
    )"; then
      evidence_line "database_migrations=latest attempts=$attempt"
      return 0
    fi
    evidence_line "database_migration_retry attempt=$attempt"
    printf '%s\n' "$output" | sed 's#prf_wallet_test:prf_wallet_test@#[REDACTED_DB_AUTH]@#g' >> "$EVIDENCE"
    attempt=$((attempt + 1))
    sleep 2
  done
  fail "DATABASE_MIGRATION_FAILED"
}

start_server() {
  if [ -n "$(lsof -ti :"$PORT" 2>/dev/null || true)" ]; then
    fail "REQUESTED_PORT_OCCUPIED port=$PORT"
    return 1
  fi
  local server_script="${QA_WALLET_REGISTRATION_SERVER_SCRIPT:-${QA_WALLET_COMPLETE_SERVER_SCRIPT:-}}"
  if [ -n "$server_script" ]; then
    PORT="$PORT" node "$server_script" > "${TMP_DIR}/server.log" 2>&1 &
    SERVER_PID=$!
    evidence_line "server_launcher=test_hook_node"
  else
    (
      cd "$ROOT"
      export PORT
      export DATABASE_URL="postgresql://prf_wallet_test:prf_wallet_test@127.0.0.1:${DB_PORT}/prf_wallet_test"
      exec pnpm exec -- node --experimental-strip-types --input-type=module <<'NODE'
import { InMemoryAuthSessionProvider } from "./apps/server/src/auth/auth-session-provider.ts"
import { createDatabase } from "./apps/server/src/db/database.ts"
import { createServer } from "./apps/server/src/server.ts"
import { createServerLifecycle } from "./apps/server/src/server-lifecycle.ts"
import { systemClock } from "./apps/server/src/time.ts"
import { createPostgresWalletCompletionService } from "./apps/server/src/wallet-completion/postgres.ts"
import { createPostgresWalletRegistrationService } from "./apps/server/src/wallet-registration/postgres.ts"
import { createRpConfig } from "./apps/server/src/webauthn/rp-config.ts"

const port = Number(process.env.PORT)
const database = createDatabase({ connectionString: process.env.DATABASE_URL })
const provider = new InMemoryAuthSessionProvider()
const rpConfig = createRpConfig({
  rpName: "PRF Wallet",
  rpIds: ["wallet.example.test"],
  origins: ["https://wallet.example.test"],
})
const app = createServer({
  mode: "test",
  sessionProvider: provider,
  devSessionIssuer: provider,
  clock: systemClock,
  walletRegistration: {
    service: createPostgresWalletRegistrationService({ database, clock: systemClock, rpConfig }),
  },
  walletCompletion: {
    service: createPostgresWalletCompletionService({ database, clock: systemClock, rpConfig }),
  },
  onClose: async () => database.destroy(),
})
const lifecycle = createServerLifecycle(app)
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, async () => {
    await lifecycle.close()
    process.exit(0)
  })
}
await lifecycle.listen({ host: "127.0.0.1", port })
NODE
    ) > "${TMP_DIR}/server.log" 2>&1 &
    SERVER_PID=$!
    evidence_line "server_launcher=qa_postgres_wallet_registration_completion"
  fi
  evidence_line "server_pid=$SERVER_PID"
  local deadline=$((SECONDS + 30))
  until [ "$SECONDS" -ge "$deadline" ]; do
    local status
    status="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${PORT}/v1/auth/session" 2>/dev/null || true)"
    if [ "$status" != "000" ] && [ -n "$status" ]; then
      evidence_line "server_ready_http_status=$status"
      return 0
    fi
    if ! kill -0 "$SERVER_PID" >/dev/null 2>&1; then
      evidence_line "server_log<<LOG"
      sed 's/dev_session_[A-Za-z0-9_-]*/[REDACTED:bearer]/g' "${TMP_DIR}/server.log" >> "$EVIDENCE" || true
      evidence_line "LOG"
      fail "SERVER_EXITED_BEFORE_READY"
      return 1
    fi
    sleep 1
  done
  fail "SERVER_READY_TIMEOUT"
}
