# Operations

## Smoke and QA Commands

Run the Todo20 documentation gate:

```bash
pnpm docs:check
node scripts/qa/assert-doc-claims.mjs
```

Run the Phase 06 platform, security, live API, and docs gates:

```bash
./scripts/qa/ios-prf-smoke.sh --fake \
  --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-ios-fake.txt
./scripts/qa/android-prf-smoke.sh --fake \
  --evidence .omo/evidence/fido2-prf-cloud-wallet/task-17-android-fake.txt
./scripts/qa/secret-scan.sh
node scripts/qa/assert-no-prf-output-api.mjs
./scripts/qa/db-only-attacker.sh
./scripts/qa/live-wallet-api.sh --case full-happy --port 43187 \
  --evidence .omo/evidence/fido2-prf-cloud-wallet/task-19-live-api.txt
pnpm docs:check
```

Run repository health checks before handoff:

```bash
pnpm lint
pnpm typecheck
pnpm test
```

## Cleanup

Live API QA starts disposable PostgreSQL state and a local server. The scripts must trap success, failure, and interruption, then remove temp DB resources, stop child PIDs, and leave port `43187` unused.

Confirm cleanup when needed:

```bash
test -z "$(lsof -ti :43187)"
```

## Evidence Expectations

Todo20 evidence belongs at:

```text
.omo/evidence/fido2-prf-cloud-wallet/task-20-docs.txt
.omo/evidence/fido2-prf-cloud-wallet/task-20-executor.md
```

Evidence must name the scenario, command invocation, exit code, binary observable, and artifact path. Do not write raw secrets, bearer tokens, cookies, PRF output, KEK, raw DEK, wallet plaintext, seed material, or recovery secrets into evidence.

## Incident Caveats

For lost-device incidents, revoke the affected credential and record that revocation prevents future unlock responses but cannot delete ciphertext already downloaded by clients.

For suspected rollback incidents, preserve server wallet version evidence and client reports. Server checks can reject stale online writes, but the server cannot guarantee rollback prevention for offline clients that already possess old ciphertext.

For recovery incidents, require client recovery material and a native PRF-capable provider. Support staff cannot reconstruct wallet keys from server records.
