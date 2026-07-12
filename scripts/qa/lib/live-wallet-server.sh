start_live_server() {
  if [ -n "$(lsof -ti :"$PORT" 2>/dev/null || true)" ]; then
    fail "REQUESTED_PORT_OCCUPIED port=$PORT"
    return 1
  fi
  (
    cd "$ROOT"
    export PORT
    export DATABASE_URL="postgresql://prf_wallet_test:prf_wallet_test@127.0.0.1:${DB_PORT}/prf_wallet_test"
    exec pnpm exec -- node --experimental-strip-types --input-type=module <<'NODE'
import { InMemoryAuthSessionProvider } from "./apps/server/src/auth/auth-session-provider.ts"
import { createDatabase } from "./apps/server/src/db/database.ts"
import { createPostgresPairingService } from "./apps/server/src/pairing/postgres.ts"
import { createServer } from "./apps/server/src/server.ts"
import { createServerLifecycle } from "./apps/server/src/server-lifecycle.ts"
import { createPostgresCredentialRevokeService } from "./apps/server/src/services/credential-revoke-service.ts"
import { createPostgresDekRotationService } from "./apps/server/src/services/dek-rotation-service.ts"
import { createPostgresRecoveryWrappingService } from "./apps/server/src/services/recovery-postgres.ts"
import { systemClock } from "./apps/server/src/time.ts"
import { createPostgresWalletCompletionService } from "./apps/server/src/wallet-completion/postgres.ts"
import { createPostgresWalletRegistrationService } from "./apps/server/src/wallet-registration/postgres.ts"
import { createPostgresWalletUnlockService } from "./apps/server/src/wallet-unlock/postgres.ts"
import { createRpConfig } from "./apps/server/src/webauthn/rp-config.ts"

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
  walletRegistration: { service: createPostgresWalletRegistrationService({ database, clock: systemClock, rpConfig }) },
  walletCompletion: { service: createPostgresWalletCompletionService({ database, clock: systemClock, rpConfig }) },
  walletUnlock: { service: createPostgresWalletUnlockService({ database, clock: systemClock, rpConfig }) },
  recovery: { service: createPostgresRecoveryWrappingService({ database, clock: systemClock, rpConfig }) },
  pairing: { service: createPostgresPairingService({ database, clock: systemClock, rpConfig }) },
  credentialRevoke: { service: createPostgresCredentialRevokeService({ database, clock: systemClock }) },
  rotation: { service: createPostgresDekRotationService({ database, rpConfig }) },
  onClose: async () => database.destroy(),
})
const lifecycle = createServerLifecycle(app)
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, async () => {
    await lifecycle.close()
    process.exit(0)
  })
}
await lifecycle.listen({ host: "127.0.0.1", port: Number(process.env.PORT) })
NODE
  ) > "${TMP_DIR}/server.log" 2>&1 &
  SERVER_PID=$!
  evidence_line "server_launcher=qa_postgres_wallet_unlock"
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
