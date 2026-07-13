# Recovery

## Recovery Warning

Recovery restores access only when the client has the required recovery material and can use a native PRF-capable provider for the replacement credential. The server stores encrypted wallet material and recovery wrapping metadata, but it cannot decrypt the wallet or recreate PRF-derived key material from database state.

Treat recovery as a client-assisted ceremony. If the user has no usable client recovery material and no capable native provider, the service cannot reconstruct the wallet.

## Client PRF and Native Provider Requirements

The replacement device must complete WebAuthn registration and prove PRF capability through the native provider. The client then submits new wrapping metadata that is bound to wallet version, credential ID, RP ID, and canonical AAD.

The server can verify WebAuthn ceremonies, version expectations, and AAD hashes. It cannot produce PRF output, KEK, raw DEK, wallet plaintext, seed material, or recovery secrets.

## Flow

1. The client requests recovery options for a wallet it owns.
2. The server returns encrypted wallet material, recovery wrapping metadata, and registration options.
3. The client uses local recovery material and native PRF output to unwrap or rotate wallet key material locally.
4. The client registers the replacement credential and submits new key wrapping metadata.
5. The server verifies the request and stores the new credential and wrapping state.

## Explicit Exclusions and Limitations

Server-alone recovery is explicitly unsupported. A server operator, database backup, support workflow, or API caller cannot recover a wallet without the client-side recovery material and native PRF provider.

Recovery does not bypass revocation or rollback limits. Revocation prevents future unlock responses for inactive credentials, but it cannot delete ciphertext already downloaded by clients. Server version checks reduce rollback exposure for online clients, but the server cannot guarantee rollback prevention for offline or compromised clients.
