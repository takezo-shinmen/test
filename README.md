# Q-Mail

Webmail between Q-Mail users that uses post-quantum cryptography in place of RSA,
with public keys and encrypted messages stored on IPFS.

| Job | Algorithm |
|---|---|
| Key encapsulation | ML-KEM-768 (FIPS 203) |
| Signatures | ML-DSA-65 (FIPS 204) |
| Message encryption | AES-256-GCM, key from HKDF-SHA256 |

## Run
Backend:

    cd backend
    python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env
    uvicorn app.main:app --env-file .env

Frontend (second terminal):

    cd frontend
    npm ci
    npm run dev

Open http://localhost:5173 and register two users (use a private window for the second).
If you ran an older version, delete `backend/qmail.db` first: the schema changed.

## Decentralised storage
The default `QMAIL_IPFS_PROVIDER=local` keeps content on disk and is **not** decentralised.
For IPFS, install [Kubo](https://docs.ipfs.tech/install/command-line/), run `ipfs init` and
`ipfs daemon`, then set `QMAIL_IPFS_PROVIDER=kubo`. (`pinata` with a JWT also works in code.)
Switch provider before registering users.

## Limitations
- Not end-to-end: the server generates keys and encrypts and decrypts.
- The server's database is central: it holds accounts, the mailbox index and key CIDs.
- Deleting mail removes it from the mailbox, not from IPFS.
- No forward secrecy, and no sending to Gmail or other SMTP servers.
- `kyber-py` and `dilithium-py` are educational libraries, not hardened for production.
- TLS is not configured here, and ordinary TLS is not necessarily post-quantum.

## Test
    cd backend && pytest
