# Security Model

## Non-Custodial Boundary

The wallet is non-custodial. The server stores encrypted wallet blobs, public WebAuthn metadata, challenge state, audit metadata, recovery wrapping metadata, pairing session state, and encrypted key wrapping records. The server does not receive wallet plaintext, PRF output, KEK, raw DEK, seed material, or recovery secret values.

The client derives wallet key material from the native WebAuthn PRF provider and encrypts or wraps material before sending it to the server. Server-side request guards reject forbidden secret fields even when nested.

## PRF Output Client Boundary

PRF output is a client-side boundary. It is produced by the authenticator or platform provider, used locally to derive a KEK, and never serialized into API requests, logs, database columns, or evidence files.

Server responses can return encrypted wallet blobs and wrapping metadata after WebAuthn assertions succeed. They must not be interpreted as decrypted wallet material.

## OS Provider Trust

iOS and Android builds trust the platform passkey and credential provider stack to enforce authenticator presence, RP ID or origin binding, Associated Domains or Digital Asset Links, and PRF extension behavior. The server verifies WebAuthn registration and assertion results, but it cannot independently prove that a platform provider kept PRF output inside the client.

Native smoke checks therefore distinguish provider-capable success from `DEVICE_UNAVAILABLE` when the required device, RP ID, origin, domain association, package, or signing certificate inputs are absent.

## DB-Only Attacker

A database-only attacker can read stored ciphertext, wallet versions, credential metadata, recovery wrapping metadata, and pairing session rows. That attacker should not be able to decrypt the wallet because the PRF-derived KEK and raw DEK are not stored in the database.

The DB-only attacker model assumes the client device and OS provider remain outside the attacker's control. If a client device is compromised after it has downloaded ciphertext and produced PRF output, this model no longer protects that local execution environment.

## Revoke and Rollback Limitation

Revocation prevents future unlock responses for a credential that the server marks inactive. It cannot delete ciphertext already downloaded by clients, cannot erase local caches outside server control, and cannot prove that an offline client discarded previously available material.

The server tracks wallet versions and can reject stale writes or stale unlock expectations when requests reach it. It cannot guarantee rollback prevention for a client that is offline, compromised, or intentionally using an older encrypted blob that it already possesses. Operators should treat rollback defense as a combination of server version checks, client state hygiene, incident response, and user action.

## Explicit Exclusions and Limitations

The system does not support server-alone recovery, server-held PRF secrets, hardware-key escrow, MPC custody, organization recovery, or server-guaranteed rollback prevention. These exclusions are security boundaries, not missing configuration.
