# Q-Mail

Webmail between Q-Mail users that uses post-quantum cryptography in place of RSA,
with public keys and encrypted messages stored on IPFS.

| Job | Algorithm |
|---|---|
| Key encapsulation | ML-KEM-768 (FIPS 203) |
| Signatures | ML-DSA-65 (FIPS 204) |
| Message encryption | AES-256-GCM, key from HKDF-SHA256 |
| Password hashing / key wrapping | scrypt + HKDF-SHA256 + AES-256-GCM |

There are no classical X25519/Ed25519 keys in the protocol. Every message is
encrypted to the recipient's ML-KEM-768 key, signed with the sender's
ML-DSA-65 key, and the sender's copy is sealed separately so Sent mail stays
readable. The only cleartext in a published IPFS envelope is a protocol version
field; from/to/subject/body all travel inside the AES-GCM ciphertext.

## Run (with real IPFS)

Q-Mail's default storage provider is your own [Kubo](https://docs.ipfs.tech/install/command-line/)
node, so keys and mail live on the IPFS network rather than only on the server.

1. Install Kubo, then in one terminal:

       ipfs init          # first time only
       ipfs daemon

2. Backend (second terminal):

       cd backend
       python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
       pip install -r requirements.txt
       cp .env.example .env
       uvicorn app.main:app --env-file .env

3. Frontend (third terminal):

       cd frontend
       npm ci
       npm run dev

Open http://localhost:5173 and register two users (use a private window for the
second), then send mail between them. Only Q-Mail-to-Q-Mail mail is supported;
the fake Gmail SMTP/IMAP settings were removed.

Existing databases from the old inline-envelope schema are migrated
automatically on startup (the old `mailbox` index table is rebuilt; old
in-flight mail rows are not recoverable without a CID).

## IPFS providers (`QMAIL_IPFS_PROVIDER`)

- `kubo` (default) — your own IPFS node. Real decentralised content addressing.
- `pinata` — hosted IPFS pinning; set `QMAIL_PINATA_JWT`.
- `local` — disk-only cache with real CIDs. **Not decentralised**; use only for
  offline development or tests.
- `mock` — in-memory; automated tests only.

Every published blob is hash-verified again on download against its CID, so a
lying gateway cannot swap a public key or an encrypted message. `/health`
reports the active provider and whether it is decentralised.

## Tests

    cd backend
    pytest

## Honest limitations

- The backend generates the ML-KEM/ML-DSA keypairs and holds unwrapped private
  keys in memory during a session so it can encrypt/decrypt on the user's behalf.
  It is not a browser-side end-to-end implementation yet.
- The SQLite database is still the central mailbox index and account directory;
  message bodies and public keys themselves are on IPFS (CIDs only in the DB).
- Deleting mail removes it from your mailbox index; it does not unpin/erase
  content from IPFS.
- No forward secrecy (static ML-KEM recipient keys), and no sending to Gmail or
  other SMTP servers.
- `kyber-py` and `dilithium-py` are pure-Python educational implementations, not
  side-channel-hardened production libraries. For a hostile-production threat
  model, swap `backend/app/pqc.py` to a FIPS-validated module (e.g. liboqs).
- TLS for the local dev server is not configured here; ordinary TLS is not
  necessarily post-quantum.
