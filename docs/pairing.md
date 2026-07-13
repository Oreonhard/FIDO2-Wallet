# Pairing

## Pairing Flow

Pairing enrolls a second device without exposing wallet plaintext or raw DEK to the server.

1. D1 creates a pairing session after a recent assertion and sends its ephemeral public key.
2. D2 joins the session with its device name and ephemeral public key.
3. D1 and D2 compare the short authentication string derived from the pre-registration transcript.
4. D1 approves the session after user confirmation.
5. D1 sends a client-encrypted DEK transfer payload through the server relay.
6. D2 completes credential registration and submits key wrapping metadata for its credential.

The server stores session state, transcript hashes, and encrypted transfer payloads. It does not learn the DEK from the relay.

## Device Enrollment

Successful pairing adds an active credential and wrapping record for D2. The new device becomes able to request unlock options and receive encrypted wallet material after WebAuthn assertion verification.

The D2 provider must satisfy the same OS provider trust and domain-binding assumptions as the original device.

## Revoke Implications

Revoking a paired credential prevents future unlock responses for that credential. It does not delete encrypted blobs or transfer payloads already downloaded by a client, and it does not prove that a device erased local state.

Operators should pair revocation with user guidance, credential rotation where supported, and incident evidence that records the limitation instead of claiming complete retroactive removal.
