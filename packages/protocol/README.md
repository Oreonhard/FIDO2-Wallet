# Protocol Contract Baseline

`@prf-wallet/protocol` is the Node TypeScript/Zod contract package for the PRF
wallet service plan. It defines wire schemas plus the client-local reference
crypto semantics used by server and native test lanes. Database, server route,
and native product behavior do not live here.

## Crypto Vector

`fixtures/wallet-crypto-v1.json` is the canonical cross-runtime vector. Its
strict exported parser is `WalletCryptoVectorFixtureSchema`. Binary values use
unpadded base64url, text uses UTF-8, and wrapping versions use base-10 text in
the PRF/HKDF context concatenations. AES-256-GCM output is ciphertext followed
by its 16-byte tag; both blob and wrapping nonces are exactly 12 bytes.

The exported reference helpers derive the PRF input and HKDF-SHA256 KEK,
canonicalize and hash wallet/wrapping AAD, encrypt/decrypt the wallet blob, and
wrap/unwrap the DEK. They never generate random material: callers must provide
32-byte client/server randoms, a local PRF output, keys, and fresh nonces. Fixed
keys, nonces, PRF output, plaintext, and expected ciphertext exist only in the
fixture. Authentication, nonce-length, key-length, and stale wrapping-version
failures use `WalletCryptoError` with stable codes.

The package artifact is an explicit source-first distribution. Its public root
and type entry both resolve to `src/index.ts`, and the package allowlist ships
only runtime source plus `README.md` and mandatory package metadata. Repository
fixtures, tests, test runners, and TypeScript project configuration are never
included in a packed artifact.

## Endpoint Registry

The public `PROTOCOL_ENDPOINT_REGISTRY` maps all 20 planned `POST` contracts to
strict request and response schemas. Path constants use Fastify-style params
such as `:walletId`, `:sessionId`, and `:credentialId`; these are equivalent to
the reviewed spec's `{walletId}` notation.

Covered contracts:

- create, registration, PRF self-test, complete, and unlock
- dev session token metadata
- recovery wrapping/options/complete
- X25519 pairing relay contracts with client-local SAS confirmation
- credential revoke and DEK rotation contracts
- transaction re-auth proof metadata

## Security Semantics

Every server request schema runs the shared forbidden-secret guard before strict
object parsing. `safeParse` returns a custom Zod issue with stable
`protocolCode`, protocol path, and message for forbidden, unsafe, or overly
complex input; it does not throw. `assertNoForbiddenServerSecrets` remains the
explicit throwing API and raises a cause-free `ProtocolError`. Requests reject
`prfOutput`, `kek`, `walletDEK`, `walletPlaintext`, `seed`, and
`recoverySecret` at any nested key path.

The guard uses an iterative worklist and fail-closed handling for proxies,
accessors, cycles, symbols, and non-plain containers. Its protocol-boundary
budgets are depth 32, 4,096 visited nodes, 8,192 own properties, 8,192 array
length, and 4 MiB aggregate string code units. Budget violations use the
generic `request_too_complex at $` error and never include request values.

Wire AAD fields are hashes. `encryptedBlobAad`, `wrappedDEKAad`, pairing
transcript/QR hashes, and payload hashes must decode to exactly 32 bytes. The
client-recomputed transfer transcript hash is also the pairing AAD binding. Raw
canonical wallet/blob AAD is client-local; source-backed
`WalletBlobAadSchema` and `DekWrappingAadSchema` define the canonical field set.

WebAuthn payload schemas are sanitized allowlists. They accept only credential
IDs, raw IDs, public-key type, allowed registration/assertion response fields,
optional authenticator attachment, and non-secret extension metadata including
`clientExtensionResults.prf.enabled` and `largeBlob.supported`/`written`.
`largeBlob.blob`, PRF results, first/second outputs, unknown extensions, and raw
full credential extras are rejected.

PRF options preserve reviewed Option A per-credential map semantics and use
current service `CredentialId` wire strings as exact map keys.
`PrfInputsByCredentialSchema` requires 1 to 32 strict entries, and both PRF
self-test and unlock options require `allowCredentials` to contain the same
unique credential ID set. Empty, duplicate, missing, extra, or unrelated IDs
are rejected.

Canonical JSON has one length-first RFC 8785 boundary. The schema and all
public parse/assert/canonicalize entry points reject input or output above
65,536 characters before parsing an oversized raw string. Schema `safeParse`
returns a stable generic issue without native parser details or raw values.

Pairing-session creation requires an existing credential ID plus a sanitized
recent assertion and an exact 32-byte D1 X25519 ephemeral public key. The
reviewed transcript at lines 839-849 includes `new_credential_id`, while the
flow at lines 879-888 compares SAS before that credential is registered. The
contract therefore uses two strict stages:

- `PairingPreRegistrationTranscriptSchema` contains protocol, session, wallet
  and version, both ephemeral public keys, and both device names. Devices
  canonicalize this transcript locally to derive and compare SAS.
- `PairingTransferTranscriptSchema` extends exactly those fields with
  `newCredentialId` after registration. Its locally recomputed 32-byte hash is
  the transfer key/AAD binding.

Join responses carry the full pre-registration transcript plus its hash, so a
server-authored hash alone is insufficient. Approval carries only `sessionId`,
`preRegistrationTranscriptHash`, and `sasConfirmed: true`. DEK transfer carries
the full transfer transcript, `transferTranscriptHash`, nonce, ciphertext, and
payload hash. Server requests and responses never carry SAS digits or plaintext
`walletDEK`.

## Server Relay Events

`PROTOCOL_SERVER_EVENT_REGISTRY` contains exactly two transport-agnostic
server-to-client pairing contracts. These are event payload schemas, not HTTP
endpoints, so the endpoint registry remains at 20 request/response pairs.

| Event | Delivery | Required protected context |
| --- | --- | --- |
| `pairing.joined` | Server to D1 after D2 joins | Full pre-registration transcript, its exact 32-byte hash, session, expiry |
| `pairing.dek-transfer.available` | Server to D2 after D1 uploads ciphertext | Full transfer transcript/hash, bounded encrypted DEK payload, exact nonce and AAD hash, session, expiry |

Both clients reconstruct and canonicalize the supplied transcript and recompute
its hash. Hash-only or loose events, SAS digits, plaintext/secret wallet data,
missing fields, and unknown fields reject. The upload request and available
event reuse the same encrypted relay field shape; only the upload request adds
the ciphertext hash used for server-side relay metadata.

No delivery transport is selected in this package. SSE, WebSocket, or long-poll
selection and implementation remain deferred to Phase 05 lifecycle hardening.

## Hardening Bounds

The reviewed spec does not set every string maximum. `PROTOCOL_STRING_LIMITS`
defines these non-normative direct-schema hardening bounds in encoded
characters:

| Field class | Maximum |
| --- | ---: |
| Branded and recovery IDs | 128 |
| User email and display name | 320 |
| RP ID / RP name | 253 / 128 |
| Device name / KDF info | 128 / 512 |
| Opaque token | 4,096 |
| Canonical JSON string | 65,536 |
| Generic non-empty base64url | 524,288 (about 384 KiB decoded) |
| WebAuthn binary | 262,144 |
| Encrypted wallet blob | 524,288 |
| Wrapped DEK/key material | 2,048 |
| Pairing encrypted DEK payload | 16,384 |
| RFC3339 timestamp | 35, with at most 9 fractional digits |

Exact cryptographic fields remain exact: SHA-256 values are 32 decoded bytes
and AES-GCM nonces are 12 decoded bytes. `deviceName` is trimmed, `kdfInfo` and
opaque tokens reject control characters, and introduced arrays remain capped.
Future phases may tighten domain limits but should not loosen the secret,
AAD, WebAuthn, or request-aggregate semantics.
