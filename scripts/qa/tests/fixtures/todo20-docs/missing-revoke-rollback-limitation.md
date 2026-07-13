# Security Model

## Non-Custodial Boundary

The wallet is non-custodial and client encrypted.

## PRF Output Client Boundary

PRF output remains client side.

## OS Provider Trust

The client trusts the OS provider.

## DB-Only Attacker

A DB-only attacker sees ciphertext.

## Revoke and Rollback Limitation

This fixture intentionally omits the required revoke and rollback caveat text.

## Explicit Exclusions and Limitations

Server-held PRF secrets are not supported.
