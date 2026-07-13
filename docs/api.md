# API Surface

All wallet APIs use JSON over HTTP. The endpoint tables define the machine-readable auth contract: `bearer` requires an `Authorization: Bearer` session, and `none-dev-only` is unauthenticated but available only in development/test because the route is not registered in production mode. Public domain-binding artifacts also remain unauthenticated. Unknown routes return a fixed 404 body that does not reflect request path, query, body, or headers.

## Auth

| Method | Path | Auth Mode | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/dev/sessions` | `none-dev-only` | Development/test session issuance; not registered in production mode. |
| `GET` | `/v1/auth/session` | `bearer` | Return the current bearer session user and expiry. |

## Create

| Method | Path | Auth Mode | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/wallets/init` | `bearer` | Reserve an initializing wallet and return registration options. |
| `POST` | `/v1/webauthn/registration/verify` | `bearer` | Verify the first credential registration for the initializing wallet. |
| `POST` | `/v1/wallets/:walletId/prf-self-test/options` | `bearer` | Issue a credential-bound PRF self-test assertion challenge. |
| `POST` | `/v1/wallets/:walletId/prf-self-test/verify` | `bearer` | Verify the PRF self-test assertion before completion. |
| `POST` | `/v1/wallets/:walletId/complete` | `bearer` | Store encrypted wallet blob and key wrapping metadata. |

Create requests must not contain PRF output, wallet plaintext, KEK, raw DEK, seed material, or recovery secrets. The server stores ciphertext and metadata only.

## Unlock

| Method | Path | Auth Mode | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/wallets/:walletId/unlock/options` | `bearer` | Return assertion options for active credentials. |
| `POST` | `/v1/wallets/:walletId/unlock/verify` | `bearer` | Verify the assertion and return encrypted wallet material plus wrapping metadata. |

Unlock verify returns encrypted material for the client to decrypt locally after deriving key material through the native PRF provider. A revoked or missing credential fails closed and does not authorize a new unlock response.

## Recovery

| Method | Path | Auth Mode | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/wallets/:walletId/recovery/wrappings` | `bearer` | Store client-produced recovery wrapping metadata and ciphertext. |
| `POST` | `/v1/wallets/:walletId/recovery/options` | `bearer` | Return encrypted wallet material, recovery wrappings, and registration options for a replacement credential. |
| `POST` | `/v1/wallets/:walletId/recovery/complete` | `bearer` | Verify replacement registration and store new passkey wrapping metadata. |

Recovery requires client-side recovery material plus a native PRF-capable provider. The server cannot recreate wallet keys from its database records.

## Pairing

| Method | Path | Auth Mode | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/wallets/:walletId/pairing/sessions` | `bearer` | Create a pairing session after recent D1 assertion. |
| `POST` | `/v1/pairing/:sessionId/join` | `bearer` | Let D2 join with an ephemeral public key. |
| `POST` | `/v1/pairing/:sessionId/approve` | `bearer` | Confirm the short authentication string and approve the session. |
| `POST` | `/v1/pairing/:sessionId/dek-transfer` | `bearer` | Relay client-encrypted DEK transfer payload. |
| `POST` | `/v1/pairing/:sessionId/complete` | `bearer` | Complete D2 credential enrollment and store wrapping metadata. |

Pairing relays transcripts and encrypted transfer payloads. It does not make the server a custodian for the DEK.

## Revoke

| Method | Path | Auth Mode | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/wallets/:walletId/credentials/:credentialId/revoke` | `bearer` | Mark a credential inactive and recommend rotation when needed. |

The revoke response includes `revocationLimitation`, which states that server revocation prevents future unlock responses but cannot delete ciphertext already downloaded by clients.

## Rotation

| Method | Path | Auth Mode | Purpose |
| --- | --- | --- | --- |
| `POST` | `/v1/wallets/:walletId/rotation/options` | `bearer` | Return current wallet material and active wrapping metadata for client-side DEK rotation. |
| `POST` | `/v1/wallets/:walletId/rotation/complete` | `bearer` | Store client-produced rotated encrypted wallet material and key wrappings. |

Rotation requests require bearer auth and client-produced ciphertext/wrapping material. The server does not receive PRF output, wallet plaintext, KEK, raw DEK, seed material, or recovery secrets during rotation.

## Response and Error Caveats

Validation failures return stable error codes such as `invalid_api_payload`, `forbidden_server_secret`, or `non_plain_input`. Ownership mismatches are collapsed into not-found style responses where appropriate.

Challenge reuse, expiry, or ceremony mismatch returns conflict-style errors. Unexpected server errors use a generic response and do not expose SQLSTATE, constraints, request secrets, or raw provider data.
