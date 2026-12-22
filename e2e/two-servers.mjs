/**
 * End-to-end acceptance test with real backend processes.
 *
 *  1. Registers alice on server A and bob on server B.
 *  2. Bob signs a server list containing his home server B and backup server C.
 *     C is given a copy of bob's encrypted vault with a SEPARATE login key for
 *     host localhost:8103 (same password + salt => same vault key).
 *  3. Alice sends a message with an encrypted attachment; bob reads it on B.
 *  4. B is stopped. A signed on-chain record (served by a local JSON-RPC stub)
 *     points first contact at bob's signed key-bundle CID and server-list CID,
 *     which are fetched from a local IPFS gateway and verified in the browser
 *     module. Alice sends while B is down and the message lands on C.
 *  5. Bob logs in on C and reads both messages + attachment.
 *
 * Run after `cd frontend && npm run build`:  node e2e/two-servers.mjs
 */
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const backend = path.join(root, 'backend');
const localPy = path.join(backend, '.venv', 'Scripts', 'python.exe');
const python = existsSync(localPy) ? localPy : (process.env.PYTHON || 'python3');
const tmp = mkdtempSync(path.join(tmpdir(), 'qmail-e2e-'));
const procs = [];
const portA = 8101, portB = 8102, portC = 8103;

function start(port, extra = {}) {
  const env = {
    ...process.env,
    QMAIL_DOMAIN: `localhost:${port}`,
    QMAIL_DB_PATH: path.join(tmp, `s${port}.db`),
    QMAIL_IPFS_PROVIDER: 'mock',
    QMAIL_POW_DIFFICULTY: '4',
    QMAIL_PROXY_ALLOW_PRIVATE: '1',
    QMAIL_ENV: 'development',
    QMAIL_SERVER_SECRET: 'e2e-secret',
    QMAIL_WEB_DIR: path.join(root, 'frontend', 'dist'),
    ...extra,
  };
  const p = spawn(python, ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', String(port)],
    { cwd: backend, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  p.stdout.on('data', (d) => { log += d; });
  p.stderr.on('data', (d) => { log += d; });
  p.logs = () => log;
  p.waitReady = async () => {
    for (let i = 0; i < 250; i++) {
      if (p.exitCode !== null) throw new Error(`server ${port} exited: ${log}`);
      try {
        const r = await fetch(`http://127.0.0.1:${port}/api/info`, { signal: AbortSignal.timeout(400) });
        if (r.ok) return;
      } catch { /* retry */ }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`server ${port} did not start: ${log}`);
  };
  procs.push(p);
  return p;
}
async function stop(p) {
  if (p.exitCode !== null) return;
  p.kill();
  await new Promise((r) => p.once('exit', r));
}
const base = (port) => `http://127.0.0.1:${port}/api`;
async function api(port, p, body, token) {
  const res = await fetch(base(port) + p, {
    method: body !== undefined ? 'POST' : 'GET',
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${res.status} ${JSON.stringify(data)} at ${p}`);
  return data;
}
const assert = (cond, msg) => { if (!cond) throw new Error(`ASSERT: ${msg}`); };
const record = (step, detail) => console.log(`PASS  ${step}${detail ? ' — ' + detail : ''}`);

// ---------------------------------------------------------- mock gateway ----
const blocks = new Map();
const gateway = createServer((req, res) => {
  const cid = req.url.split('/').pop();
  const bytes = blocks.get(cid);
  if (!bytes) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
  res.end(bytes);
});
await new Promise((r) => gateway.listen(0, '127.0.0.1', r));
const gatewayUrl = `http://127.0.0.1:${gateway.address().port}/ipfs`;

// ------------------------------------------------------- mock JSON-RPC ------
let chainRecord = null; // { keyBundleCid, serverListCid }
function pad32(hex) { return hex.padStart(64, '0'); }
function encodeUint(n) { return pad32(BigInt(n).toString(16)); }
function encodeString(s) {
  const b = Buffer.from(s, 'utf8');
  const padded = Buffer.concat([b, Buffer.alloc((32 - (b.length % 32)) % 32)]);
  return encodeUint(b.length) + padded.toString('hex');
}
function encodeRecord(rec) {
  const owner = '000000000000000000000000' + '12'.repeat(20);
  const key = encodeString(rec.keyBundleCid);
  const list = encodeString(rec.serverListCid);
  const headSize = 5 * 32;
  const keyOffset = headSize;
  const listOffset = headSize + key.length / 2;
  return '0x' + owner + encodeUint(keyOffset) + encodeUint(listOffset) + encodeUint(1) + encodeUint(0) + key + list;
}
const rpc = createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    let payload;
    try { payload = JSON.parse(raw); } catch { res.writeHead(400); res.end(); return; }
    const one = (call) => {
      if (call.method === 'eth_call' && chainRecord) return { jsonrpc: '2.0', id: call.id, result: encodeRecord(chainRecord) };
      if (call.method === 'eth_chainId') return { jsonrpc: '2.0', id: call.id, result: '0xaa36a7' };
      return { jsonrpc: '2.0', id: call.id, result: '0x' };
    };
    const out = Array.isArray(payload) ? payload.map(one) : one(payload);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(out));
  });
});
await new Promise((r) => rpc.listen(0, '127.0.0.1', r));
const rpcUrl = `http://127.0.0.1:${rpc.address().port}`;

process.env.VITE_REGISTRY_ADDRESS = '0x' + 'ab'.repeat(20);
process.env.VITE_REGISTRY_CHAIN_ID = '11155111';
process.env.VITE_SEPOLIA_RPC_URL = rpcUrl;
process.env.VITE_IPFS_GATEWAYS = gatewayUrl;

async function main() {
  const A = start(portA);
  const B = start(portB);
  let C = start(portC);
  await Promise.all([A.waitReady(), B.waitReady(), C.waitReady()]);

  // Load the real frontend crypto/service modules through Vite's SSR loader.
  const vitePath = path.join(root, 'frontend', 'node_modules', 'vite', 'dist', 'node', 'index.js');
  const { createServer: createVite } = await import(pathToFileURL(vitePath).href);
  const vite = await createVite({
    root: path.join(root, 'frontend'), server: { middlewareMode: true }, appType: 'custom', logLevel: 'error',
  });
  const q = await vite.ssrLoadModule('/src/crypto/qmail.ts');
  const email = await vite.ssrLoadModule('/src/services/emailService.ts');

  // Minimal browser globals; rewrite localhost URLs to IPv4 for Node fetch.
  const realFetch = globalThis.fetch;
  globalThis.fetch = (url, init) => {
    const s = String(url);
    const m = /^https?:\/\/localhost:(\d+)(.*)$/.exec(s);
    if (m) return realFetch(`http://127.0.0.1:${m[1]}${m[2]}`, init);
    return realFetch(url, init);
  };
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    clear: () => store.clear(),
  };

  const aliceAddr = `alice@localhost:${portA}`;
  const bobAddr = `bob@localhost:${portB}`;
  const bobBackup = `bob@localhost:${portC}`;
  const password = 'correct horse battery';

  const aliceReg = await email.register(aliceAddr, password);
  const bobReg = await email.register(bobAddr, password);
  record('registered alice on server A and bob on server B', `${aliceAddr}, ${bobAddr}`);

  // Bob signs a server list with home B + backup C (version 1).
  const bobList = await email.publishServerList(bobAddr, [`http://localhost:${portC}`]);
  assert(bobList.version === 1, 'bob server list version 1');
  const bobUser = await api(portB, '/users/bob');
  const bobListDoc = await api(portB, '/server-list/bob');
  const bobKeyCid = bobUser.cid;
  const bobListCid = bobListDoc.cid;
  blocks.set(bobKeyCid, Buffer.from(bobUser.raw, 'base64'));
  blocks.set(bobListCid, Buffer.from(bobListDoc.raw, 'base64'));
  record('published signed server list containing B and backup C', `list CID ${bobListCid.slice(0, 14)}…`);

  // Provision bob's encrypted vault on C with a separate login key for C's
  // host, then push the signed server list there (the real browser flow).
  const prov = await email.provisionBackup(bobAddr, `http://localhost:${portC}`);
  assert(prov.cid === bobKeyCid, `backup stores the same key bundle CID (${prov.cid} vs ${bobKeyCid})`);
  assert(prov.listVersion === 1, `backup received signed server list v${prov.listVersion}`);
  const cUser = await api(portC, '/users/bob');
  assert(cUser.kem_pub === bobUser.kem_pub && cUser.dsa_pub === bobUser.dsa_pub, 'backup has the same public keys');
  record('provisioned encrypted vault on backup C with separate login key', bobBackup);

  // Alice sends a message with an encrypted attachment while B is up.
  const attachmentText = 'Q-Mail secret attachment payload '.repeat(200);
  const attachmentBytes = new TextEncoder().encode(attachmentText);
  const attFile = { name: 'note.txt', type: 'text/plain', size: attachmentBytes.length,
    arrayBuffer: async () => attachmentBytes.slice().buffer };
  const sent1 = await email.send(aliceAddr, bobAddr, 'Hello with attachment',
    'This is a post-quantum test message.', [attFile]);
  assert(!sent1.warning, `first send clean: ${sent1.warning}`);
  record('alice sent message + encrypted attachment to bob', `servers=${sent1.servers}`);

  // Bob logs in on B, reads and verifies the message and attachment.
  await email.login(bobAddr, password);
  const inboxB = await email.fetchMail(bobAddr);
  const allB = [...inboxB.inbox, ...inboxB.requests];
  assert(allB.length === 1, `bob B message count ${allB.length}`);
  const first = allB[0];
  assert(first.verified && first.body.includes('post-quantum test message'), 'B message verified');
  assert(first.attachments?.length === 1, 'B attachment present');
  assert(new TextDecoder().decode(first.attachments[0].data) === attachmentText, 'B attachment bytes match');
  assert(bobReg.fingerprint === q.fingerprint({ kem: q.fromB64(bobUser.kem_pub), dsa: q.fromB64(bobUser.dsa_pub) }), 'bob fingerprint stable');
  record('bob read and verified message + attachment on B', first.subject);

  // Stop home server B. Publish bob's on-chain record to the mock registry:
  // key bundle CID + signed server list CID. First contact during the outage
  // must use this signed on-chain server list to find backup server C.
  await stop(B);
  chainRecord = { keyBundleCid: bobKeyCid, serverListCid: bobListCid };
  record('stopped primary server B; on-chain record points at signed list + key bundle', 'outage begins');

  const sent2 = await email.send(aliceAddr, bobAddr, 'Outage mail',
    'Sent while the primary server is down via the signed server list.', [attFile]);
  assert(!sent2.warning, `outage send succeeded: ${sent2.warning}`);
  record('alice first-contact during B outage delivered via signed on-chain server list to C', 'routed to backup');

  // Bob logs in on backup C with the separate login key and reads both messages.
  const loginC = await email.login(bobBackup, password);
  assert(loginC.fingerprint === bobReg.fingerprint, 'backup login unlocks same identity');
  const inboxC = await email.fetchMail(bobBackup);
  const allC = [...inboxC.inbox, ...inboxC.requests];
  const outage = allC.find((m) => m.subject === 'Outage mail');
  assert(outage && outage.verified, 'outage message decrypted and verified on C');
  assert(outage.attachments?.length === 1, 'outage attachment present on C');
  assert(new TextDecoder().decode(outage.attachments[0].data) === attachmentText, 'outage attachment bytes match');
  assert(allC.some((m) => m.subject === 'Hello with attachment' && m.verified), 'earlier message also readable on C');
  record('bob logged into backup C with separate login key and read both messages', outage.subject);

  // Account recovery with the recovery key: server proves itself, user signs a
  // single-use challenge, vault re-encrypts under a new password and recovery key.
  const newPassword = 'another correct horse battery';
  const recovered = await email.recover(aliceAddr, aliceReg.recoveryKey, newPassword);
  assert(recovered.fingerprint === aliceReg.fingerprint, 'recovery restores the same identity');
  assert(recovered.recoveryKey && recovered.recoveryKey !== aliceReg.recoveryKey, 'recovery rotates the recovery key');
  email.logout(aliceAddr);
  const oldLogin = await email.login(aliceAddr, password).then(() => null, (e) => String(e));
  assert(oldLogin && /invalid|incorrect|password|401/i.test(oldLogin), `old password rejected after recovery: ${oldLogin}`);
  const newLogin = await email.login(aliceAddr, newPassword);
  assert(newLogin.fingerprint === aliceReg.fingerprint, 'new password logs in to the same identity');
  const sentA = await email.fetchMail(aliceAddr);
  assert(sentA.sent.length === 2, `alice Sent folder retained both messages, got ${sentA.sent.length}`);
  record('recovery with recovery key rotated credentials and restored mailbox access', aliceAddr);

  await stop(A); await stop(C);
  await vite.close();
}

let failed = false;
try {
  await main();
} catch (e) {
  failed = true;
  console.error('E2E FAILED:', e);
  for (const p of procs) if (p.exitCode === null) console.error(`--- server log ---\n${p.logs()}`);
} finally {
  for (const p of procs) { if (p.exitCode === null) p.kill(); }
  gateway.close();
  rpc.close();
  try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
}
process.exit(failed ? 1 : 0);
