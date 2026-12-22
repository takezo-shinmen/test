# Q-Mail

Post-quantum mail between Q-Mail servers. Cryptography runs in the browser, so servers only
ever see public keys and ciphertext.

| Job | Algorithm (replaces RSA) |
|---|---|
| Key encapsulation | ML-KEM-768 (FIPS 203) |
| Signatures | ML-DSA-65 (FIPS 204) |
| Message encryption | AES-256-GCM, key from HKDF-SHA256 |
| Private key protection | scrypt, encrypted in the browser |

Addresses look like `alice@mail.example.com` (`name@server`). Anyone who runs the app on a
server can mail anyone on any other Q-Mail server: the sender's browser delivers the encrypted
message straight to the recipient's server. Public keys and messages are stored in IPFS.

## Run one server
    cd frontend && npm ci && npm run build
    cd ../backend
    python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env        # set QMAIL_DOMAIN, see below
    uvicorn app.main:app --env-file .env --port 8000

Open http://localhost:8000, register, and mail `name@localhost:8000`. To try two servers on one
machine, start a second one on port 8001 with its own `QMAIL_DB_PATH` and `QMAIL_DOMAIN=localhost:8001`.

## Going public
Put the server behind HTTPS (for example Caddy or nginx with Let's Encrypt) and set
`QMAIL_DOMAIN` to its host name. Browsers only talk to other servers over HTTPS
(plain HTTP only for localhost), and sessions and passwords need it.

## Decentralised storage
`QMAIL_IPFS_PROVIDER=local` (default) keeps files on disk and is **not** decentralised. For IPFS
run Kubo (`ipfs init`, `ipfs daemon`) and set `QMAIL_IPFS_PROVIDER=kubo`; `pinata` with a JWT is
also supported. A single node holds a single copy: pin on more than one node for redundancy.

## Limitations (read before claiming more)
- A password cannot be recovered. Losing it means losing the mail.
- Keys are pinned the first time you see an address; a later change is flagged, never silent.
  The first contact is trust-on-first-use: compare fingerprints out of band.
- Opening your mailbox contacts senders' servers for their public keys, revealing your IP to them.
- A server can see who mails whom (addresses on the delivery, timing, sizes), not contents or subjects.
- Anyone can deliver to any mailbox; rate limits and a quota apply, but there is no spam filter.
- Messages are limited to about 175 KB; no attachments. Deleting mail does not delete it from IPFS.
- No forward secrecy: a stolen private key opens that user's old mail.
- No mail to Gmail or other SMTP servers.
- The first page load comes from the server, so a malicious server could serve bad code; verify the
  build if you do not run your own server.
- `@noble/post-quantum` is self-audited, not independently audited.

## Test
    cd backend && pytest        cd frontend && npm test
