# FIDO2 + WebAuthn PRF Cloud Wallet

WebAuthn PRF를 이용해 클라이언트에서 지갑 암호화 키를 파생하고, 서버에는 암호화된 지갑과 wrapping metadata만 저장하는 클라우드 지갑 서비스입니다.

현재 baseline은 **Phase 1~6** 범위를 포함합니다. 프로토콜·암호화 계약, PostgreSQL 스키마, 인증/WebAuthn 기반, 네이티브 PRF 경계, create/unlock/recovery/pairing/revoke 서버 흐름, platform smoke gate, security QA, live API QA, 운영 문서까지 구현되어 있습니다.

## 구현 범위

- TypeScript/Zod 기반 API 및 암호화 계약
- PostgreSQL 16 마이그레이션과 repository
- bearer session 인증과 사용자 소유권 격리
- WebAuthn registration/assertion 검증
- wallet init → registration → PRF self-test → encrypted completion 상태 전이
- challenge replay, cross-user 접근, 중복 완료 방어
- plaintext, PRF output, KEK, raw DEK, recovery secret 서버 유입 차단
- iOS/Android PRF provider 및 서버 전송 payload sanitizer 기반
- 실제 HTTP/DB QA와 SIGINT cleanup 자동화
- recovery, pairing, credential revoke API와 rollback/revoke 한계 문서화

## Phase 06 Documentation Set

- [Security model](./docs/security-model.md): 비수탁 경계, PRF output client boundary, OS provider trust, DB-only attacker, revoke/rollback limitation.
- [API surface](./docs/api.md): create, unlock, recovery, pairing, revoke endpoint와 response/error caveat.
- [Native PRF](./docs/native-prf.md): iOS/Android smoke setup, Associated Domains, Digital Asset Links, `DEVICE_UNAVAILABLE` 처리.
- [Recovery](./docs/recovery.md): recovery warning, client PRF/native provider 필요 조건, 복구 한계.
- [Pairing](./docs/pairing.md): pairing flow, device enrollment, revoke implication.
- [Operations](./docs/operations.md): smoke/QA command, cleanup, evidence expectation, incident caveat.

빠른 문서 QA:

```bash
pnpm docs:check
node scripts/qa/assert-doc-claims.mjs
```

## 서버 API

| Method | Path | 설명 |
| --- | --- | --- |
| `POST` | `/v1/dev/sessions` | development/test용 session 발급 |
| `GET` | `/v1/auth/session` | 현재 bearer session 확인 |
| `POST` | `/v1/wallets/init` | initializing wallet 예약 및 registration options 생성 |
| `POST` | `/v1/webauthn/registration/verify` | credential 등록 검증 |
| `POST` | `/v1/wallets/:walletId/prf-self-test/options` | credential별 PRF self-test options 생성 |
| `POST` | `/v1/wallets/:walletId/prf-self-test/verify` | assertion 검증 및 self-test 통과 처리 |
| `POST` | `/v1/wallets/:walletId/complete` | 암호화 blob과 key wrapping metadata 저장 |
| `POST` | `/v1/wallets/:walletId/unlock/options` | unlock assertion options 생성 |
| `POST` | `/v1/wallets/:walletId/unlock/verify` | assertion 검증 후 암호화 wallet material 반환 |
| `POST` | `/v1/wallets/:walletId/recovery/wrappings` | client-produced recovery wrapping 저장 |
| `POST` | `/v1/wallets/:walletId/recovery/options` | recovery ceremony options와 encrypted material 반환 |
| `POST` | `/v1/wallets/:walletId/recovery/complete` | replacement credential 등록과 wrapping 저장 |
| `POST` | `/v1/wallets/:walletId/pairing/sessions` | D1 pairing session 생성 |
| `POST` | `/v1/pairing/:sessionId/join` | D2 pairing join |
| `POST` | `/v1/pairing/:sessionId/approve` | SAS 확인 후 pairing approve |
| `POST` | `/v1/pairing/:sessionId/dek-transfer` | client-encrypted DEK transfer relay |
| `POST` | `/v1/pairing/:sessionId/complete` | D2 credential enrollment 완료 |
| `POST` | `/v1/wallets/:walletId/credentials/:credentialId/revoke` | credential revoke와 rotation recommendation |
| `POST` | `/v1/wallets/:walletId/rotation/options` | client-side DEK rotation options 반환 |
| `POST` | `/v1/wallets/:walletId/rotation/complete` | rotated encrypted wallet material과 wrapping 저장 |

알 수 없는 경로는 요청 path/query/body/header를 반사하지 않는 고정 404 응답을 반환합니다.

## 프로젝트 구조

```text
apps/server/       Fastify, WebAuthn, PostgreSQL 서버
apps/ios/          Swift PRF provider 및 payload sanitizer
apps/android/      Kotlin/Android PRF provider 및 payload sanitizer
packages/protocol/ API 계약, 보안 guard, 암호화 vector
scripts/qa/        환경 진단, 실제 HTTP/DB QA, phase gate
fixtures/          금지 입력 QA fixture
```

## 요구 사항

- Node.js `22.23.1`
- pnpm `10.14.0`
- Docker 또는 호환 container runtime
- PostgreSQL 16
- 선택 사항: Xcode와 iOS 18+ simulator
- 선택 사항: JDK 17과 Android SDK

버전 기준은 [`.node-version`](./.node-version), [`package.json`](./package.json), [`pnpm-workspace.yaml`](./pnpm-workspace.yaml)에 고정되어 있습니다.

## 설치

```bash
corepack enable
pnpm install --frozen-lockfile
pnpm qa:doctor
```

## 검증

루트 계약 및 QA 테스트:

```bash
pnpm test
pnpm typecheck
pnpm lint
pnpm build
pnpm docs:check
```

서버 전체 테스트는 PostgreSQL이 필요합니다. Compose DB를 사용할 때:

```bash
docker compose up -d postgres
TEST_DATABASE_URL='postgresql://prf_wallet_test:prf_wallet_test@127.0.0.1:5432/prf_wallet_test' \
  pnpm --dir apps/server test
docker compose down -v
```

서버 정적 검증:

```bash
pnpm --dir apps/server typecheck
pnpm --dir apps/server lint
pnpm --dir apps/server build
```

## 실제 QA

QA 스크립트는 disposable PostgreSQL 16과 로컬 서버를 시작하고, HTTP/DB assertion을 수행한 뒤 성공·실패·중단 시 모두 자원을 정리합니다.

```bash
./scripts/qa/wallet-registration-flow.sh \
  --case init-happy \
  --port 43187 \
  --user test-user-1 \
  --device 'iPhone 16 Pro' \
  --evidence /tmp/wallet-registration.txt

./scripts/qa/wallet-registration-flow.sh \
  --case forbidden-prf-cross-user \
  --port 43187 \
  --user-a test-user-1 \
  --user-b test-user-2 \
  --forbidden-fixture fixtures/forbidden-prf-registration.json \
  --evidence /tmp/wallet-registration-negative.txt

./scripts/qa/wallet-complete-flow.sh \
  --case happy \
  --port 43187 \
  --evidence /tmp/wallet-complete.txt

./scripts/qa/wallet-complete-flow.sh \
  --case forbidden-secret \
  --forbidden walletDEK \
  --forbidden prfOutput \
  --port 43187 \
  --evidence /tmp/wallet-complete-negative.txt
```

## 네이티브 테스트

iOS:

```bash
./apps/ios/xcodebuild-prfwallet.sh test -scheme PRFWallet \
  -destination 'platform=iOS Simulator,name=iPhone 16'
```

Android:

```bash
./gradlew :apps:android:testDebugUnitTest
```

## 서버 실행

Production mode는 PostgreSQL 연결이 필수입니다.

```bash
NODE_ENV=production \
HOST=127.0.0.1 \
PORT=3000 \
DATABASE_URL='postgresql://USER:PASSWORD@HOST:5432/DATABASE' \
pnpm --dir apps/server start
```

현재 production 시작 명령은 마이그레이션을 자동 적용하지 않습니다. 실행 전에 [`apps/server/migrations`](./apps/server/migrations)의 스키마가 적용되어 있어야 합니다. 로컬 E2E 확인에는 위 QA 스크립트 사용을 권장합니다.

## 보안 원칙

- PRF output과 wallet plaintext는 클라이언트 경계를 벗어나지 않습니다.
- Recovery에는 client-side recovery material과 native PRF provider가 필요하며, 서버는 wallet key를 자체 재생성할 수 없습니다.
- Revocation prevents future unlock responses, but cannot delete ciphertext already downloaded by clients.
- Server version checks reduce rollback exposure for online clients, but cannot guarantee rollback prevention for offline or compromised clients.
- 서버 request schema는 `prfOutput`, `kek`, `walletDEK`, `walletPlaintext`, `seed`, `recoverySecret`을 중첩 위치와 관계없이 거부합니다.
- encrypted blob과 wrapping AAD는 canonical metadata hash로 결합됩니다.
- cross-user wallet 조회는 소유권 정보를 노출하지 않도록 처리됩니다.
- 예기치 않은 DB/route 오류는 원문, SQLSTATE, constraint 정보를 응답에 포함하지 않습니다.
- PostgreSQL transaction 실패 시 wallet, challenge, blob, wrapping 상태가 함께 rollback됩니다.

자세한 프로토콜·암호화 계약은 [`packages/protocol/README.md`](./packages/protocol/README.md)를 참고하세요.

## 로드맵

- 완료: Phase 1 계약 baseline
- 완료: Phase 2 DB/auth/WebAuthn/native 기반
- 완료: Phase 3 서버 wallet create 흐름
- 완료: Phase 4 네이티브 create/unlock E2E 기반
- 완료: Phase 5 recovery, pairing, credential lifecycle
- 완료: Phase 6 QA/docs handoff
- 예정: Phase 7 full final review와 handoff
