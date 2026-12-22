# Q-Mail

Post-quantum mail between Q-Mail servers. All message encryption, signing, key
recovery and IPFS CID verification run in the browser; servers store public
keys and ciphertext, never plaintext or private keys.

| Job | Algorithm |
|---|---|
| Key encapsulation | ML-KEM-768 (FIPS 203) |
| Signatures | ML-DSA-65 (FIPS 204) |
| Message / attachment encryption | AES-256-GCM, key from HKDF-SHA256 |
| Private key protection | scrypt (N=2^17) + AES-256-GCM in the browser |

Addresses look like `alice@mail.example.com` (`name@server`). Q-Mail does **not**
interoperate with external email (Gmail, Outlook, SMTP); the UI and client reject
non-Q-Mail addresses with a clear error.

## What is decentralised — and what is not

Decentralised:

- **Delivery**: the sender's browser encrypts once per recipient and delivers the
  ciphertext directly to every server on the recipient's signed server list.
- **Storage**: public keys, server lists and encrypted message/attachment chunks
  live in IPFS (Kubo + IPFS Cluster, replication factor 3). Every block the
  browser downloads is verified against its CID before parsing or decrypting.
- **Backup servers**: a user can sign a versioned server list (ML-DSA) containing
  backup servers and provision an encrypted copy of their vault there. Each
  server gets a separate login key derived for its host name; the password,
  vault key and private keys never leave the browser.
- **Identity discovery**: an optional on-chain registry (Solidity, Sepolia)
  maps `name@server` to the owner wallet, key-bundle CID and server-list CID.
  First contact during a home-server outage can find the backup servers from
  this signed record.

Not decentralised / trust still required:

- **The web client** is served by a Q-Mail server. A malicious server could
  serve modified JavaScript. Use reproducible builds and compare the release
  hash (below), or run your own server.
- **Servers see metadata**: account name, IP addresses, delivery timing, message
  sizes, and who sends mail to whom. Backup servers see the same metadata for
  the mail they replicate. IPFS pinning nodes also see block sizes and access
  patterns. Message contents, subjects and attachments remain encrypted.
- **IPFS copies held by others cannot be erased.** Deleting a message drops this
  server's references and unpins/GCs blocks once the reference count reaches
  zero, but any other node or recipient that copied a block can keep it.
- **No post-quantum wallet signatures**: the Sepolia registry uses secp256k1
  (`ecrecover`). The ML-DSA-signed key bundle and server list referenced by CID
  remain the post-quantum identity.
- **DNS, TLS and the Ethereum RPC / IPFS gateways** are conventional centralised
  dependencies.
- **No spam filter or reputation system**: anyone can deliver to a mailbox
  subject to Proof-of-Work, rate limits, block lists and quotas. Unknown senders
  land in **Requests**.
- **@noble/post-quantum is not independently audited** (self-audited). The
  browser crypto has not had a third-party security audit.

## Repository layout

| Path | Contents |
|---|---|
| `backend/app/main.py` | FastAPI API: accounts, recovery, delivery, mail, sync, prekeys, proxy, registry proofs |
| `backend/app/{db,ipfs,limits,pow,proxy,registry,backup}.py` | DB (SQLAlchemy async), IPFS (Kubo/Cluster/Pinata, mock only in tests), Redis limiter, PoW, SSRF-safe proxy, registry proof, encrypted backup |
| `backend/alembic/` | Alembic initial schema (`0001_initial`) |
| `frontend/src/crypto/{qmail,cid,pow}.ts` | Browser PQC envelope, vault/recovery, key bundle/server list/prekeys, CID verification, PoW |
| `frontend/src/services/{emailService,registry}.ts` | End-to-end mail client and viem registry client |
| `contracts/` | `QMailRegistry.sol` and Foundry tests |
| `e2e/two-servers.mjs` | Real-process E2E acceptance test |
| `scripts/` | `backup.sh`, `restore.sh`, `reproducible-build.sh`, `release-hash.mjs` |
| `Dockerfile`, `docker-compose.yml` | PostgreSQL + Redis + Kubo + IPFS Cluster + backend |
| `.github/workflows/ci.yml` | Backend tests, frontend lint/test/audit/build, two-server E2E |

## Configuration

Only the `*.example` files are committed; real `.env` files, logs and databases
are git-ignored. There are four example environment files:

| File | Used by | Purpose |
|---|---|---|
| `.env.example` (root) | `docker compose up --build` | Compose-wide settings interpolated by `docker-compose.yml`: database/cluster secrets, server secret, domain, and the Vite build args baked into the frontend image |
| `backend/.env.example` | Local single-machine backend | SQLite fallback, localhost Kubo, `QMAIL_ENV=development`; documents every backend variable read in code (with defaults and production-required markers). Copy to `backend/.env` |
| `backend/.env.docker.example` | Backend inside the Compose network | Production-mode settings using Compose host names (`postgres`, `redis`, `kubo0..2`, `cluster0`) |
| `frontend/.env.example` | Vite dev server / local builds | `VITE_*` settings (dev backend host, Sepolia registry, IPFS gateways); copy to `frontend/.env` for local development |

The root file uses `POSTGRES_PASSWORD` and `CLUSTER_SECRET` without the `QMAIL_`
prefix because those values configure the official `postgres` and
`ipfs-cluster` container images directly; `docker-compose.yml` interpolates
them into the backend's `QMAIL_DATABASE_URL` and `QMAIL_CLUSTER_SECRET`.
Settings consumed only by the backend keep the `QMAIL_` prefix.

## Run one server locally

Prerequisites: Python 3.11+, Node 22+, and an IPFS provider (Kubo daemon or
Pinata JWT; the old local-disk provider was removed — `local` now raises an
error). `mock` exists only for automated tests/E2E.

Local setup uses `backend/.env.example` (127.0.0.1 host names, SQLite fallback,
`QMAIL_ENV=development`). The Docker stack has a separate
`backend/.env.docker.example` and root `.env.example` with Compose host names
(`postgres`, `redis`, `kubo0..2`, `cluster0`) and `QMAIL_ENV=production`.

```powershell
cd frontend
npm ci
npm run build

cd ..\backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
# .env.example already points at localhost Kubo/:5001 and SQLite; adjust if needed.
.\.venv\Scripts\python.exe -m uvicorn app.main:app --env-file .env --port 8000
```

On Linux/macOS activate the venv with `source .venv/bin/activate` instead.

Open `http://localhost:8000`. Registration shows a 64-hex recovery key once;
store it offline. Private keys and session tokens live only in memory, so a
page reload requires logging in again. Only preferences/security settings are
persisted to `localStorage`.

For a second local server use another port (for example 8001) with its own
`QMAIL_DB_PATH` and `QMAIL_DOMAIN=localhost:8001`.

### Full stack with Docker Compose

Copy the root `.env.example` to `.env` and replace `POSTGRES_PASSWORD`,
`QMAIL_SERVER_SECRET` and `CLUSTER_SECRET` with long random values (the
Compose file requires them). Then `docker compose up --build` starts PostgreSQL,
Redis, three Kubo nodes (`kubo0..2`), three IPFS Cluster peers (`cluster0..2`)
and the backend (which runs `alembic upgrade head` and serves the built
frontend). Production mode (`QMAIL_ENV=production`) refuses missing or default
server/database/cluster secrets; `QMAIL_ENV=development` is the explicit local
mode. The Docker Compose stack was not executed in the authoring environment
(Docker not installed there).

Web3/IPFS frontend settings are Docker build arguments in `Dockerfile` and
`docker-compose.yml`: `VITE_REGISTRY_ADDRESS`, `VITE_REGISTRY_CHAIN_ID`,
`VITE_SEPOLIA_RPC_URL`, `VITE_IPFS_GATEWAYS`. Set them in root `.env` before
building. Testing against a deployed Sepolia contract requires Foundry, a
funded deployer key and Sepolia RPC access; this was not run in the authoring
environment.

### IPFS replication and limits

- Provider `kubo` is the default and requires Kubo. `QMAIL_KUBO_API` accepts a
  comma-separated list; Compose lists all three Kubo APIs so reads fail over if
  one node is down. If `QMAIL_CLUSTER_API` is set, pins are requested with
  replication factor `QMAIL_IPFS_REPLICAS=3` across the three Cluster peers.
- Uploaded blocks are ciphertext or signed public documents only. `/api/blobs`
  requires either proof-of-work bound to the uploaded bytes or a short-lived
  HMAC-signed ticket issued to a logged-in user.
- Anonymous upload controls: per-IP byte quota (`QMAIL_MAX_UPLOAD_BYTES_PER_IP`
  per `QMAIL_UPLOAD_IP_WINDOW`), total blob storage limit
  (`QMAIL_MAX_TOTAL_BLOB_BYTES`), and periodic unpinning of old unreferenced
  blobs (`QMAIL_BLOB_GC_INTERVAL`, `QMAIL_BLOB_TTL`).
- Limits are advertised by `/api/info` and shown in Compose:
  clear message 5 MB, attachments 10 MB, 256 encrypted chunks, envelope
  180 KB per chunk (body chunk cap ~64 KB, attachment chunk 48 KB). In practice
  the 256-chunk limit caps a message plus attachments at roughly 12 MB together.
  Mailbox/Sent/Requests quotas are 50/20/10 MB.

### Two-server E2E test

Requires the backend virtualenv (or `PYTHON=python3`) and a built frontend:

```sh
cd frontend && npm ci && npm run build && cd ..
node e2e/two-servers.mjs
```

It starts three real backend processes and uses a local IPFS gateway and local
JSON-RPC stub for the on-chain record. It registers Alice on server A and Bob on
server B, Bob publishes a signed server list with backup C and provisions his
encrypted vault on C (separate login key), Alice sends a message with an
encrypted attachment, Bob reads/verifies it on B, B is stopped, Alice sends
again during the outage using the signed on-chain server list to reach C, Bob
logs into C with the separate login key and reads both messages, and Alice
recovers her account with her recovery key.

### Real-browser smoke test

With a built frontend and Chrome (or Edge/Chromium via `CHROME_PATH`):

```sh
cd frontend && npm ci && npm run build && cd ..
node e2e/browser-smoke.mjs
```

It drives two headless Chrome instances over the DevTools protocol against a
real backend and verifies register, send with attachment, decrypting the
attachment in the recipient UI, reply, delete, logout and login with the
existing account.

## Backup servers

In the Security modal, add backup server URLs (HTTPS; plain HTTP only for
localhost), acknowledge that backup servers see metadata, and click **Sign,
publish & provision backups**. This:

1. signs a versioned server list with the user's ML-DSA key (the server rejects
   versions that are not greater than the stored one; the client rejects older
   versions than its local cache);
2. registers the same account name, salt, encrypted vault, recovery vault, key
   bundle and signed public keys on each backup server, with an auth key derived
   for that server's host name;
3. pushes the signed server list to the backup server.

Messages are encrypted for the recipient's public keys and delivered to every
server in the signed list (two attempts per server). All copies share the same
message ID and attachment chunk CIDs; the client merges duplicates by message
ID, syncs read state and delete tombstones, and catches up on downtime by
fetching all cursor pages plus `/api/sync`. Password changes currently apply to
the active server only; re-provisioning an existing backup account after a
password change is a documented limitation (the backup rejects duplicate
registration).

Remote public-key bundles, prekeys and server lists are fetched by the browser
through the user's own server (`/api/proxy/keys`, `/api/proxy/prekeys`,
`/api/proxy/server-list`). The proxy allows only HTTPS public destinations (HTTP
loopback only with `QMAIL_PROXY_ALLOW_PRIVATE=1` for local dev/tests), rejects
redirects, checks every resolved IP against private/link-local ranges, and caps
response sizes.

## On-chain registry (Sepolia)

`contracts/src/QMailRegistry.sol` stores `name@server → (owner, keyBundleCid,
serverListCid, version, revoked)` and emits `RecordUpdated` / `RecordRevoked`.
Publishing requires the server's EIP-191 authorisation proof over
`keccak256(abi.encode(server, name, owner, keyBundleCid, serverListCid, chainid, contract))`,
verified against an admin-set signer for that server, preventing one server from
squatting names in another server's namespace. Versions must strictly increase
and revoked records cannot be updated.

Build/deploy (Foundry):

```sh
cd contracts
forge test
forge create --rpc-url "$SEPOLIA_RPC_URL" --private-key "$DEPLOYER_KEY" src/QMailRegistry.sol:QMailRegistry
cast send <registry> "setServerSigner(string,address)" "mail.example.com" <server-signer-address> --rpc-url "$SEPOLIA_RPC_URL" --private-key "$DEPLOYER_KEY"
```

Backend: `QMAIL_REGISTRY_CONTRACT`, `QMAIL_REGISTRY_SIGNER_KEY`,
`QMAIL_REGISTRY_CHAIN_ID=11155111`. Frontend: `VITE_REGISTRY_ADDRESS`,
`VITE_REGISTRY_CHAIN_ID`, `VITE_SEPOLIA_RPC_URL`, `VITE_IPFS_GATEWAYS`.

The contract and Foundry tests were written but **not compiled or deployed in
the authoring environment** (Foundry and Sepolia credentials were unavailable).
The backend proof and frontend viem read/verify path are exercised by tests and
the E2E test's local JSON-RPC stub.

## Encryption, keys and privacy

- **Key bundle**: browser-built, self-signed JSON (`v, kem, dsa, name, server,
  kyber_public_key, dilithium_public_key, sig`) stored verbatim in IPFS. Login
  verifies its signature against the returned DSA key and its CID.
- **Message envelope**: ML-KEM-768 ciphertext, AES-GCM nonce and body ciphertext;
  optional ML-KEM-signed rotating prekey id plus `chunks` (extra body ciphertext
  chunks) and `blobs` (attachment ciphertext chunk CIDs). Large messages are
  padded and split in the browser; the server refcounts every body/attachment
  CID so delete/rearchive unpins them at zero refs.
- **Prekeys**: signed rotating ML-KEM prekeys derived from the archive key seed
  via HKDF. If the sender finds a valid prekey, they encrypt to it (`prekey`
  field); `openAuto` tries identity key, prekey, then archive key.
- **Archive re-encryption**: after opening with a non-archive key, the browser
  re-encrypts the original signed payload to the archive KEM key and calls
  `/api/mail/{id}/rearchive`; old envelope chunks are unpinned. **Archive-key
  theft exposure**: the archive key is stored wrapped in the password vault; an
  attacker who obtains the vault and password/recovery key can decrypt archived
  mail, and deterministic prekeys can be derived from the archive seed. There is
  no forward secrecy.
- **Recovery**: registration creates a random recovery key and stores
  `recovery_vault = lockKeys(recoveryKey, keys)`. Recovery fetches a single-use
  server ML-DSA challenge; the browser verifies the server signature, unlocks
  keys with the recovery key, signs the challenge under the `qmail-recovery`
  context, sets a new password vault and rotates the recovery key.
- **PoW**: deliver requests require a nonce such that SHA-256 of
  `qmail-pow-v1\n{recipient}\n{sha256(canonical envelope)}\n{expires}\n{nonce}`
  has the server's difficulty leading zero bits. Solutions are bound to
  recipient/envelope/expiry and stored single-use. The canonical envelope is
  byte-identical between `backend/app/pow.py` and `frontend/src/crypto/pow.ts`.
- **CID verification**: every message envelope, body chunk, attachment chunk,
  key bundle and server list fetched by the browser is checked against its CID
  (dag-pb/UnixFS or raw sha2-256) before use.
- **Passwords**: scrypt derives a vault key from password + salt; the vault key
  encrypts the private keys. The login auth key is HKDF-derived per server host,
  so one server never receives another server's login key.
- **Metadata visibility**: servers see account names, IPs, sender/recipient
  addresses on delivery, timestamps, folder placement, envelope/chunk sizes and
  read/delete state. Subjects, bodies and attachments are inside the signed
  ciphertext and are not visible. Servers can also learn which public keys a
  user looks up through the proxy (they perform the fetch on the user's behalf).
- **Deletion**: deleting drops the server's references and unpins/GCs blocks
  with zero references; copies already downloaded by recipients or pinned by
  other IPFS nodes cannot be erased.

## Encrypted backups

`backend/app/backup.py` creates a `QMBK1` file: scrypt-derived key +
AES-256-GCM over JSON containing a database dump (SQLite file in tests, or
`pg_dump --format=custom` for PostgreSQL) and the IPFS pin manifest. Restore
decrypts, runs `pg_restore --clean --if-exists` (or restores the SQLite file)
and re-pins/adds recorded CIDs.

```sh
export QMAIL_BACKUP_PASSPHRASE='a long random passphrase'   # keep offline
sh scripts/backup.sh  /secure/backups/qmail-$(date +%F).qmb
sh scripts/restore.sh /secure/backups/qmail-2026-01-01.qmb
```

Schedule `backup.sh` with cron/systemd. `POST /api/admin/backup` intentionally
returns 404: backups run out-of-band. Tested end-to-end with SQLite + mock IPFS
in `backend/tests/test_security_backup.py`; PostgreSQL `pg_dump`/`pg_restore`
and real IPFS re-pinning were not executed locally. If every IPFS copy of a
block is lost, the pin manifest can re-add it only from a node that still has
it.

## Reproducible build and release hash

`scripts/reproducible-build.sh` runs `npm ci` + `npm run build` with a fixed
`SOURCE_DATE_EPOCH` and calls `scripts/release-hash.mjs`, which writes
`frontend/dist/SHA256SUMS` and `frontend/dist/BUILD_HASH`.

Current local build evidence (Windows, Node 22.14.0, npm 11.10):

```
dist tree SHA-256: f167b753c74b9e77c447a99004bb8b7ea8b32c1e467732006876c79a7e835429
```

No remote release artifact was published from this environment; publish the
`BUILD_HASH`/`SHA256SUMS` with the release and compare after rebuilding.

## Limitations

- **Not fixable**: IPFS copies held by others cannot be erased; servers and
  gateways always see metadata; wallet signatures are not post-quantum; external
  email/SMTP is out of scope.
- **Not independently audited**: `@noble/post-quantum` and this codebase.
- **No forward secrecy**; archive-key theft exposes archived mail.
- **TOFU**: first contact pins keys; a later key change blocks sending/reading
  until the user explicitly trusts the new fingerprint. The on-chain record
  helps discovery, not a guarantee that the chain itself is honest/available.
- **Account-name enumeration cannot be fully hidden**: registration returns 409
  for a taken name, and `/api/users/{name}` plus delivery return 404 for unknown
  names because senders need real public keys to encrypt. `/api/salt` returns a
  stable fake salt, and lookup/delivery-lookup endpoints apply strict per-IP
  rate limits (`QMAIL_LOOKUP_LIMIT` per `QMAIL_LOOKUP_WINDOW`) to make bulk
  discovery impractical.
- **Sender proof does not hide delivery metadata**: block lists and the
  known-contact Inbox rule apply only to senders who prove their ML-DSA
  identity with a delivery signature verified against their published key.
  Unproven senders always go to **Requests** and are limited by IP after
  proof-of-work is checked.
- **Password changes are not replicated** to already-provisioned backup accounts.
- **No spam filtering**, no HTML mail rendering, and a browser bundle-size
  warning from viem (~680 KB JS, ~215 KB gzip).

## License

MIT — see [LICENSE](LICENSE).

## Verification report (phase acceptance)

Status labels: **Fixed** = implemented and tested locally; **Fixed — not run
here** = implemented, but the runtime/tool was unavailable locally; **Partly
fixed**; **Not fixable**.

| Phase / item | Status | Evidence |
|---|---|---|
| 1. Pin `cryptography`, `kyber-py`, `dilithium-py`, deps | Fixed | `backend/requirements.txt` fully pinned |
| 1. Delete legacy modules/tests (`federation.py`, `pqc.py`, `keystore.py`, `sessions.py`, `demo.py`) | Fixed | removed; no references; tests pass |
| 1. Protocol tests, pytest pythonpath, npm audit, CI | Fixed | 18 backend + 17 frontend tests; `npm audit` 0 vulnerabilities; `backend/pytest.ini`; `.github/workflows/ci.yml` |
| 2. PostgreSQL async SQLAlchemy + Alembic + Redis limiter + Compose | Fixed — not run here | `backend/app/db.py`, `alembic/versions/0001_initial.py`, `limits.py`, `docker-compose.yml`; backend tests use SQLite/in-memory; Docker/PostgreSQL/Redis not available locally |
| 3. Stable fake `/api/salt`, rate-limited registration (name enumeration documented) | Fixed | `test_accounts_login_logout_and_salt_hiding`; README limitations |
| 3. PoW bound to recipient/envelope/expiry, single-use | Fixed | `test_pow_requests_blocks_and_quotas`; frontend PoW tests; E2E |
| 3. Per-sender/IP limits, block list, Requests folder + quota, `/api/sent` limits | Fixed | `test_pow_requests_blocks_and_quotas`, `test_cursor_pagination_read_delete_sync_and_unpin` |
| 3. Recovery key + signed server challenge | Fixed | `test_recovery_requires_signed_server_challenge`; E2E recovery step rotates recovery key and rejects old password |
| 4. Remove local IPFS provider; Kubo + Cluster replication 3 | Fixed — not run here | `test_local_provider_removed_and_unpin_gc`; Compose/Kubo/Cluster config; no Docker locally |
| 4. Upload only encrypted data/public keys; browser CID-verifies every block | Fixed | `test_signed_raw_bundle_is_stored_verbatim`; frontend CID tests; all client fetches verify CID; E2E with attachment chunks |
| 4. Delete drops refs, unpins/GCs at zero refs; document non-erasable copies | Fixed / Not fixable (others' copies) | `test_cursor_pagination_read_delete_sync_and_unpin`, `test_local_provider_removed_and_unpin_gc`, `test_chunked_blobs_and_rearchive`; README + UI state copies cannot be erased |
| 5. Solidity registry, update/revocation, server proof vs squatting | Fixed — not run here (Foundry/Sepolia unavailable) | `contracts/src/QMailRegistry.sol`, `contracts/test/QMailRegistry.t.sol`; backend `test_server_list_version_and_prekeys_and_registry_proof` |
| 5. viem browser integration; chain lookup/CID/ML-DSA checks, block mismatch; wallet not PQ documented | Fixed — browser-wallet write path not exercised | `frontend/src/services/registry.ts`, `lookupViaChain`, `KeyChanged`; E2E reads the record via viem from a local JSON-RPC stub and falls back during outage; wallet write path untested without a browser wallet |
| 6. Optional backup server, encrypted vault/mailbox, signed versioned server list, separate login key | Fixed | `provisionBackup`; vault-key/login-key test; E2E provisions backup C via browser flow and logs in there |
| 6. Send to all listed servers with retries; merge by message ID; sync read/delete; catch up; reject old list versions | Fixed (password replication limitation documented) | E2E `servers=2`; client retries/merge/sync/pagination; `test_server_list_version_and_prekeys_and_registry_proof`, `test_cursor_pagination_read_delete_sync_and_unpin` |
| 7. Signed rotating ML-KEM prekeys | Fixed | `test_server_list_version_and_prekeys_and_registry_proof`; prekey frontend tests; E2E uses proxy-fetched prekeys |
| 7. Open re-encrypts to archive key, unpins original; document archive-key theft | Fixed | `test_chunked_blobs_and_rearchive`; E2E opens messages; README archive-key exposure |
| 7. Proxy remote key fetches with SSRF/size protection | Fixed | `/api/proxy/keys`, `/api/proxy/prekeys`, `/api/proxy/server-list`; `test_ssrf_validation_blocks_private_and_wrong_scheme`, `test_proxy_size_limit_and_redirects`; E2E fetches remote keys/prekeys/list through own server |
| 7. Reproducible build + published release hash | Fixed locally / release not published | `scripts/reproducible-build.sh`, `scripts/release-hash.mjs`; current tree hash `f167b753…835429` |
| 8. Cursor pagination replaces 200 cap; encrypted chunked attachments; Reply All; working preferences | Fixed | backend pagination + chunk tests; compose/attachments UI; Reply All uses recipients; preferences wired in `App.tsx`/`EmailList`/`Compose`/`EmailDetail` |
| 9. Remove "tamper-proof" overclaim; accurate decentralisation/limits UI | Fixed | README and Security modal text |
| 9. Automated encrypted PostgreSQL + IPFS pin backup with tested restore | Fixed — SQLite/mock tested; Postgres not run here | `test_encrypted_backup_and_restore`, `scripts/backup.sh`, `scripts/restore.sh` |
| 9. Larger messages via encrypted chunking with clear limits | Fixed | 256 chunks; UI limits from `/api/info`; tests and E2E attachment |
| 9. First contact during outage via signed on-chain server list + E2E | Fixed (mock chain RPC/gateway) | E2E step "first-contact during B outage delivered via signed on-chain server list to C" |
| 9. Warning before enabling backup server; external email clear error | Fixed | Security modal metadata acknowledgement; `send`/`parseAddress` rejects non-Q-Mail addresses |
| Acceptance: two servers register, send/read with attachment, stop one node, delivery still works | Fixed | `node e2e/two-servers.mjs` passes all 9 steps locally |

### Commands run locally

```text
backend:  .venv\Scripts\python.exe -m pytest -q   -> 18 passed
frontend: npm run lint                            -> clean
frontend: npm test                                -> 2 files, 17 passed
frontend: npm run build                           -> success (tsc + vite)
frontend: npm audit --audit-level=high            -> 0 vulnerabilities
e2e:      node e2e/two-servers.mjs                -> 9 PASS
hash:     node scripts/release-hash.mjs frontend/dist -> f167b753…835429
```

Not run locally: `docker compose up`, PostgreSQL/Redis integration, IPFS
Kubo/Cluster replication, `forge test`/Sepolia deployment, shell scripts
(`sh` unavailable on Windows; equivalent commands were exercised via the
backend tests and Node hash script). CI wires these where runners support them.
