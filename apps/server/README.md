# PRF Wallet Server

Fastify 5, Kysely, PostgreSQL 16, SimpleWebAuthn으로 구현한 PRF cloud wallet 서버입니다.

## 현재 기능

- development/test session 발급과 bearer 인증
- WebAuthn RP 설정 및 registration/assertion 검증
- wallet init과 credential registration
- PRF self-test options/verify
- encrypted wallet completion
- 소유권 격리, challenge replay 방어, transaction rollback
- 고정된 404/500 오류 경계와 비밀값 비노출

## 환경 변수

| 이름 | 기본값 | 설명 |
| --- | --- | --- |
| `NODE_ENV` | `production` | `development`, `test`, `production` |
| `HOST` | `127.0.0.1` | IPv4 listen address |
| `PORT` | `3000` | listen port |
| `DATABASE_URL` | 없음 | production에서 필수인 PostgreSQL URL |
| `DATABASE_SCHEMA` | 없음 | 선택 PostgreSQL schema |

`DATABASE_SCHEMA`를 지정하려면 `DATABASE_URL`도 필요합니다. Production mode는 DB가 없으면 안전한 설정 오류로 종료합니다.

## 실행

저장소 루트에서:

```bash
NODE_ENV=production \
DATABASE_URL='postgresql://USER:PASSWORD@HOST:5432/DATABASE' \
pnpm --dir apps/server start
```

Production 시작 과정은 migration을 자동 실행하지 않습니다. [`migrations`](./migrations)를 먼저 적용해야 합니다.

## 테스트

PostgreSQL-backed 테스트에는 `TEST_DATABASE_URL`을 사용할 수 있습니다.

```bash
docker compose up -d postgres
TEST_DATABASE_URL='postgresql://prf_wallet_test:prf_wallet_test@127.0.0.1:5432/prf_wallet_test' \
  pnpm --dir apps/server test
docker compose down -v

pnpm --dir apps/server typecheck
pnpm --dir apps/server lint
pnpm --dir apps/server build
```

실제 wallet 생성 흐름은 저장소 루트의 [`scripts/qa/wallet-registration-flow.sh`](../../scripts/qa/wallet-registration-flow.sh)와 [`scripts/qa/wallet-complete-flow.sh`](../../scripts/qa/wallet-complete-flow.sh)로 검증합니다.
