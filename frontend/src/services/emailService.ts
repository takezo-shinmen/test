import * as q from '../crypto/qmail';
import { computeCidV0, verifyCid } from '../crypto/cid';
import { signDelivery, solvePow, solveUploadPow } from '../crypto/pow';
import { lookupChainRecord } from './registry';
import type { Email, EmailAttachment } from '../types';

/** name@host[:port] - strict, because the host part becomes a URL. */
const ADDRESS = /^([a-z0-9][a-z0-9._-]{0,31})@([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::\d{1,5})?)$/;

export function parseAddress(address: string) {
  const m = ADDRESS.exec(address.trim().toLowerCase());
  if (!m) throw new Error('Use a Q-Mail address like name@server (for example alice@localhost:8000)');
  const [, name, host] = m;
  const local = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
  return { name, host, address: `${name}@${host}`, base: `${local ? 'http' : 'https'}://${host}/api` };
}

export class AuthError extends Error {}
export class KeyChanged extends Error {}
export class OfflineError extends Error {}

export interface ServerInfo {
  service: string; version: number; domain: string; pow_difficulty: number;
  max_message_bytes: number; max_attachment_bytes: number; max_envelope_bytes: number;
  max_chunks: number; external_email: boolean;
}

/** Private keys and tokens live only in memory: a reload means logging in again. */
interface Session {
  address: string;
  /** The address recorded in the signed key bundle (home server). */
  canonical: string;
  token: string;
  keys: q.Keys;
  vaultKey: Uint8Array;
  /** Snapshot of the encrypted account data used to provision backup servers. */
  salt: Uint8Array;
  vault: string;
  recoveryVault: string;
  bundleRaw: Uint8Array;
  info: ServerInfo;
}
const sessions = new Map<string, Session>();
const cache = new Map<string, Email>();
const infoCache = new Map<string, ServerInfo>();

const need = (address: string) => {
  const s = sessions.get(address);
  if (!s) throw new AuthError('Please log in again');
  return s;
};
const isLocalHost = (host: string) => /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);

interface CallInit { method?: string; body?: unknown; token?: string; timeout?: number }
async function callBase<T>(base: string, path: string, init: CallInit = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(base.replace(/\/$/, '') + path, {
      method: init.method || (init.body ? 'POST' : 'GET'),
      headers: {
        ...(init.body ? { 'Content-Type': 'application/json' } : {}),
        ...(init.token ? { Authorization: `Bearer ${init.token}` } : {}),
      },
      body: init.body ? JSON.stringify(init.body) : undefined,
      signal: AbortSignal.timeout(init.timeout ?? 30000),
      credentials: 'omit',
    });
  } catch {
    throw new OfflineError(`Cannot reach the Q-Mail server at ${base}`);
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message = typeof data.detail === 'string' ? data.detail : `Server error ${res.status}`;
    if (res.status === 401 && init.token) throw new AuthError(message);
    const err = new Error(message) as Error & { status?: number };
    err.status = res.status;
    throw err;
  }
  return data as T;
}
const call = <T>(address: string, path: string, init: CallInit = {}) =>
  callBase<T>(parseAddress(address).base, path, init);

const serverUrl = (address: string) => {
  const { host } = parseAddress(address);
  return `${isLocalHost(host) ? 'http' : 'https'}://${host}`;
};
const urlBase = (url: string) => `${url.replace(/\/+$/, '')}/api`;

export async function getInfo(address: string): Promise<ServerInfo> {
  const { base, host } = parseAddress(address);
  const hit = infoCache.get(base);
  if (hit) return hit;
  const info = await callBase<ServerInfo>(base, '/info', { timeout: 8000 });
  if (info.service !== 'qmail') throw new Error('That server is not a Q-Mail server');
  infoCache.set(base, info);
  if (info.domain !== host) infoCache.set(base, info);
  return info;
}
async function getInfoBase(base: string, address: string): Promise<ServerInfo> {
  const hit = infoCache.get(base);
  if (hit) return hit;
  const info = await callBase<ServerInfo>(base, '/info', { timeout: 8000 });
  if (info.service !== 'qmail') throw new Error('That server is not a Q-Mail server');
  infoCache.set(base, info);
  if (!info.domain) info.domain = parseAddress(address).host;
  return info;
}

export async function getLimits(address: string) {
  const info = await getInfo(address);
  return {
    maxMessageBytes: info.max_message_bytes,
    maxAttachmentBytes: info.max_attachment_bytes,
    maxChunks: info.max_chunks,
    maxEnvelopeBytes: info.max_envelope_bytes,
    powDifficulty: info.pow_difficulty,
  };
}

// ---------------------------------------------------------- key pinning ----
// The first key seen for an address is remembered. A later change is never
// accepted silently: a server could be trying to read mail or forge a sender.
const pinKey = (me: string, them: string) => `qmail-pin|${me}|${them}`;
const readPin = (me: string, them: string) => {
  try { return localStorage.getItem(pinKey(me, them)); } catch { return null; }
};
const writePin = (me: string, them: string, fp: string) => {
  try { localStorage.setItem(pinKey(me, them), fp); } catch { /* pin lasts only as long as the page */ }
};
export const trustNewKey = (me: string, them: string, fp: string) => writePin(me, them, fp);
export function checkPin(me: string, them: string, keys: q.PublicKeys) {
  const fp = q.fingerprint(keys);
  const pinned = readPin(me, them);
  if (!pinned) writePin(me, them, fp);
  return { fp, changed: !!pinned && pinned !== fp };
}

interface LookedUp {
  keys: q.PublicKeys;
  name: string;
  server: string;
  raw: Uint8Array;
  cid: string;
  serverListCid?: string | null;
}

function verifyBundleResponse(r: { kem_pub: string; dsa_pub: string; cid: string; raw: string }): LookedUp {
  const raw = q.fromB64(r.raw);
  if (!verifyCid(r.cid, raw)) throw new Error('The key bundle does not match its CID');
  const bundle = q.verifyKeyBundle(raw);
  if (q.toB64(bundle.keys.kem) !== r.kem_pub || q.toB64(bundle.keys.dsa) !== r.dsa_pub)
    throw new Error('The key bundle does not match the advertised public keys');
  return { keys: bundle.keys, name: bundle.name, server: bundle.server, raw, cid: r.cid };
}

const canonicalAddress = (address: string, looked: LookedUp | null) => {
  const local = parseAddress(address).name;
  if (looked && looked.name === local && looked.server) return `${looked.name}@${looked.server}`;
  return address;
};

async function lookupDirect(address: string): Promise<LookedUp> {
  const { name } = parseAddress(address);
  const r = await call<{ kem_pub: string; dsa_pub: string; cid: string; raw: string; server_list_cid?: string | null }>(
    address, `/users/${name}`, { timeout: 8000 });
  return { ...verifyBundleResponse(r), serverListCid: r.server_list_cid };
}

/** Remote key fetches go through the user's own server so the recipient server
 * never sees the reader's IP. Localhost fallback keeps local multi-server dev working. */
async function lookupKeys(me: string, address: string): Promise<LookedUp> {
  const target = parseAddress(address);
  await getInfo(address);
  const s = need(me);
  try {
    const r = await call<{ kem_pub: string; dsa_pub: string; cid: string; raw: string }>(me, '/proxy/keys', {
      token: s.token, body: { address: target.address }, timeout: 12000,
    });
    return verifyBundleResponse(r);
  } catch (e) {
    if (e instanceof AuthError) throw e;
    if (!isLocalHost(target.host)) throw e;
    return lookupDirect(target.address);
  }
}

async function fetchIpfsBlock(cid: string): Promise<Uint8Array> {
  const env = import.meta.env as Record<string, string | undefined>;
  const gateways = (env.VITE_IPFS_GATEWAYS || 'https://ipfs.io/ipfs,https://dweb.link/ipfs')
    .split(',').map((x) => x.trim().replace(/\/+$/, '')).filter(Boolean);
  let last = 'no gateway configured';
  for (const gw of gateways) {
    try {
      const res = await fetch(`${gw}/${cid}`, { signal: AbortSignal.timeout(15000) });
      if (!res.ok) { last = `gateway ${gw} returned ${res.status}`; continue; }
      const bytes = new Uint8Array(await res.arrayBuffer());
      if (bytes.length > 512 * 1024) { last = 'block too large'; continue; }
      if (!verifyCid(cid, bytes)) { last = `gateway ${gw} returned content that does not match the CID`; continue; }
      return bytes;
    } catch (e) {
      last = e instanceof Error ? e.message : 'gateway failed';
    }
  }
  throw new Error(`Could not fetch ${cid} from IPFS: ${last}`);
}

export interface ChainLookup { keys: q.PublicKeys; servers: string[]; keyCid: string; serverListCid: string; version: number }

/** First contact while the home server is down: signed record -> key bundle CID -> signed server list CID. */
export async function lookupViaChain(address: string): Promise<ChainLookup | null> {
  const { name, host } = parseAddress(address);
  const record = await lookupChainRecord(name, host);
  if (!record || record.revoked) return null;
  const bundleRaw = await fetchIpfsBlock(record.keyBundleCid);
  const bundle = q.verifyKeyBundle(bundleRaw);
  if (bundle.name !== name) throw new Error('On-chain key bundle is for a different name');
  const listRaw = await fetchIpfsBlock(record.serverListCid);
  const doc = q.verifyServerList(listRaw, bundle.keys.dsa);
  if (doc.address.split('@')[0] !== name) throw new Error('On-chain server list is for a different name');
  if (!doc.servers.length) throw new Error('On-chain server list is empty');
  return { keys: bundle.keys, servers: doc.servers, keyCid: record.keyBundleCid,
    serverListCid: record.serverListCid, version: record.version };
}

// ------------------------------------------------------------ server list ---
const listVersionKey = (address: string) => `qmail-server-list-version|${address}`;
const readVersion = (address: string) => {
  try { return Number(localStorage.getItem(listVersionKey(address)) || 0); } catch { return 0; }
};
const writeVersion = (address: string, version: number) => {
  try { if (version >= readVersion(address)) localStorage.setItem(listVersionKey(address), String(version)); } catch { /* ignore */ }
};

function checkServerListVersion(address: string, version: number) {
  if (version < readVersion(address))
    throw new Error(`Rejected an outdated server list for ${address} (version ${version})`);
}

export function parseServerList(raw: Uint8Array, dsaPub: Uint8Array, expectedAddress?: string): q.ServerList {
  const doc = q.verifyServerList(raw, dsaPub);
  if (expectedAddress && doc.address !== expectedAddress && doc.address.split('@')[0] !== expectedAddress.split('@')[0])
    throw new Error('Server list belongs to a different address');
  return doc;
}

async function fetchServerList(me: string, address: string, keys: q.PublicKeys): Promise<{ servers: string[]; version: number }> {
  const { name, host, address: normalized } = parseAddress(address);
  try {
    let r: { cid: string; raw: string; version: number };
    try {
      r = await call<{ cid: string; raw: string; version: number }>(me, '/proxy/server-list', {
        token: need(me).token, body: { address: normalized }, timeout: 8000,
      });
    } catch (e) {
      if (e instanceof AuthError) throw e;
      if (!isLocalHost(host)) throw e;
      r = await call<{ cid: string; raw: string; version: number }>(address, `/server-list/${name}`, { timeout: 8000 });
    }
    const raw = q.fromB64(r.raw);
    if (!verifyCid(r.cid, raw)) throw new Error('Server list does not match its CID');
    const doc = parseServerList(raw, keys.dsa, normalized);
    checkServerListVersion(normalized, doc.version);
    writeVersion(normalized, doc.version);
    return { servers: doc.servers, version: doc.version };
  } catch (e) {
    if (e instanceof Error && e.message.startsWith('Rejected')) throw e;
    // Offline or list unavailable: fall back to the signed on-chain server list.
    const chain = await lookupViaChain(normalized).catch(() => null);
    if (chain) {
      const doc = q.verifyServerList(await fetchIpfsBlock(chain.serverListCid), keys.dsa);
      checkServerListVersion(normalized, doc.version);
      writeVersion(normalized, doc.version);
      return { servers: doc.servers, version: doc.version };
    }
    return { servers: [], version: 0 };
  }
}

export async function publishServerList(me: string, serversInput: string[]) {
  const s = need(me);
  const { name, address, host } = parseAddress(me);
  const own = serverUrl(address);
  const servers = [...new Set([own, ...serversInput.map((x) => x.trim().replace(/\/+$/, '')).filter(Boolean)])];
  for (const srv of servers) {
    if (!/^https:\/\/|^http:\/\/(localhost|127\.0\.0\.1)/.test(srv))
      throw new Error(`Server URLs must use HTTPS (plain HTTP only for localhost): ${srv}`);
  }
  // The server keeps the highest version; a fresh browser has no local cache,
  // so start above whatever version the server already holds.
  let remoteVersion = 0;
  try { remoteVersion = (await call<{ version: number }>(address, `/server-list/${name}`, { timeout: 5000 })).version || 0; } catch { /* none yet */ }
  const version = Math.max(readVersion(address), remoteVersion) + 1;
  const { doc, raw } = q.buildServerList(`${name}@${(await getInfo(me)).domain || host}`, servers, version, s.keys);
  const r = await call<{ cid: string; version: number }>(address, '/server-list', {
    token: s.token, body: { raw: q.toB64(raw) },
  });
  writeVersion(address, r.version);
  return { ...r, doc, raw, servers };
}

/**
 * Copy this account's encrypted vault/key bundle (and signed server list) to a
 * backup server, registering a SEPARATE login key derived for that host. The
 * backup server never learns the password, vault key or private keys.
 */
export async function provisionBackup(me: string, serverUrlInput: string) {
  const s = need(me);
  const { name, host: homeHost, address } = parseAddress(me);
  const url = serverUrlInput.trim().replace(/\/+$/, '');
  if (!/^https:\/\//.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(url))
    throw new Error(`Server URLs must use HTTPS (plain HTTP only for localhost): ${url}`);
  const targetHost = new URL(url).host;
  if (targetHost === homeHost) throw new Error('That URL is your home server, not a backup server');
  if (!s.recoveryVault) throw new Error('This account has no recovery vault to copy');
  const base = `${url}/api`;
  const auth = q.loginKeyFor(s.vaultKey, targetHost);
  const body = {
    name, salt: q.toB64(s.salt), auth,
    kem_pub: q.toB64(s.keys.kem), dsa_pub: q.toB64(s.keys.dsa),
    vault: s.vault, recovery_vault: s.recoveryVault, key_bundle: q.toB64(s.bundleRaw),
  };
  let token: string;
  let cid: string;
  let existed = false;
  try {
    const r = await callBase<{ token: string; cid: string }>(base, '/register', { body });
    token = r.token; cid = r.cid;
  } catch (e) {
    if ((e as { status?: number }).status !== 409) throw e;
    // Already provisioned: log in with the backup-host login key to push the list.
    const lr = await callBase<{ token: string }>(base, '/login', { body: { name, auth } });
    token = lr.token; cid = ''; existed = true;
  }
  let listVersion = 0;
  try {
    const cur = await call<{ raw: string; version: number }>(address, `/server-list/${name}`, { timeout: 8000 });
    const pushed = await callBase<{ version: number }>(base, '/server-list', { token, body: { raw: cur.raw } });
    listVersion = pushed.version;
  } catch { /* list may not be published yet or backup already has equal version */ }
  void callBase(base, '/logout', { method: 'POST', body: {}, token }).catch(() => {});
  return { server: url, cid, existed, listVersion };
}

export async function fetchRemoteServerList(address: string): Promise<{ doc: q.ServerList; raw: Uint8Array; version: number }> {
  const target = parseAddress(address);
  const looked = await lookupDirect(target.address);
  const r = await call<{ cid: string; raw: string; version: number }>(target.address, `/server-list/${target.name}`);
  const raw = q.fromB64(r.raw);
  if (!verifyCid(r.cid, raw)) throw new Error('Server list does not match its CID');
  const doc = parseServerList(raw, looked.keys.dsa, target.address);
  return { doc, raw, version: doc.version };
}

// ------------------------------------------------------------- prekeys -----
export async function publishPrekeys(me: string) {
  const s = need(me);
  const info = await getInfo(me);
  const { name } = parseAddress(me);
  const address = `${name}@${info.domain}`;
  for (let i = 0; i < 3; i++) {
    const keyId = `pk-${Date.now()}-${i}`;
    const expires = Math.floor(Date.now() / 1000) + 86400;
    const item = q.createSignedPrekey(address, s.keys, keyId, expires);
    await call(me, '/prekeys', {
      token: s.token,
      body: { key_id: item.key_id, kem_pub: item.kem_pub, signature: item.signature, expires: item.expires },
    });
  }
}

export async function fetchPrekey(me: string, address: string, keys: q.PublicKeys) {
  const target = parseAddress(address);
  try {
    let r: { items: { key_id: string; kem_pub: string; signature: string; expires: number }[] };
    try {
      r = await call<{ items: { key_id: string; kem_pub: string; signature: string; expires: number }[] }>(
        me, '/proxy/prekeys', { token: need(me).token, body: { address: target.address }, timeout: 8000 });
    } catch (e) {
      if (e instanceof AuthError) throw e;
      if (!isLocalHost(target.host)) throw e;
      r = await call<{ items: { key_id: string; kem_pub: string; signature: string; expires: number }[] }>(
        address, `/prekeys/${target.name}`, { timeout: 6000 });
    }
    for (const item of r.items) {
      if (item.expires * 1000 < Date.now()) continue;
      if (q.verifyPrekey(item, target.address, keys.dsa)) return item;
    }
  } catch (e) {
    if (e instanceof AuthError) throw e;
  }
  return null;
}

// ---------------------------------------------------------- chain identity --
/** Ask this server for its EIP-191 proof and publish the record from the user's wallet. */
export async function registryProof(me: string, owner: string, serverListCid?: string) {
  const s = need(me);
  const looked = await lookupDirect(me);
  return call<{ name: string; server: string; owner: string; keyBundleCid: string; serverListCid: string;
    chainId: number; contract: string; digest: string; proof: string }>(me, '/registry/proof', {
    token: s.token,
    body: { owner, key_cid: looked.cid, server_list_cid: serverListCid || looked.serverListCid || '' },
  });
}

// ------------------------------------------------------------- accounts ----
export async function register(addressInput: string, password: string) {
  const { name, host, address } = parseAddress(addressInput);
  if (password.length < 12) throw new Error('Use a password of at least 12 characters');
  const info = await getInfo(address);
  if (info.domain !== host) throw new Error(`Addresses on this server end with @${info.domain}`);
  const keys = q.generateKeys();
  const salt = q.newSalt();
  const { auth, vaultKey } = await q.passwordKeys(password, salt, address);
  const recoveryKey = q.newRecoveryKey();
  const bundle = q.buildKeyBundle(name, info.domain, keys);
  const vault = await q.lockKeys(vaultKey, keys);
  const recoveryVault = await q.lockKeys(recoveryKey, keys);
  const r = await call<{ token: string; cid: string }>(address, '/register', {
    body: {
      name, salt: q.toB64(salt), auth,
      kem_pub: q.toB64(keys.kem), dsa_pub: q.toB64(keys.dsa),
      vault, recovery_vault: recoveryVault, key_bundle: q.toB64(bundle),
    },
  });
  const session: Session = {
    address, canonical: address, token: r.token, keys, vaultKey,
    salt, vault, recoveryVault, bundleRaw: bundle, info,
  };
  sessions.set(address, session);
  void publishPrekeys(address).catch(() => {});
  return { address, fingerprint: q.fingerprint(keys), recoveryKey: q.toB64(recoveryKey) };
}

export async function login(addressInput: string, password: string) {
  const { name, address } = parseAddress(addressInput);
  const info = await getInfo(address);
  const { salt } = await call<{ salt: string }>(address, `/salt/${name}`);
  const saltBytes = q.fromB64(salt);
  const { auth, vaultKey } = await q.passwordKeys(password, saltBytes, address);
  const r = await call<{ token: string; vault: string; key_cid: string; key_bundle: string;
    recovery_vault: string | null; kem_pub: string; dsa_pub: string; server_list_cid: string | null }>(
    address, '/login', { body: { name, auth } });
  const looked = verifyBundleResponse({ kem_pub: r.kem_pub, dsa_pub: r.dsa_pub, cid: r.key_cid, raw: r.key_bundle });
  const keys = await q.unlockKeys(vaultKey, r.vault, looked.keys);
  sessions.set(address, {
    address, canonical: canonicalAddress(address, looked), token: r.token, keys, vaultKey,
    salt: saltBytes, vault: r.vault, recoveryVault: r.recovery_vault || '', bundleRaw: looked.raw, info,
  });
  void publishPrekeys(address).catch(() => {});
  return { address, fingerprint: q.fingerprint(keys) };
}

function parseRecoveryKey(input: string): Uint8Array {
  const clean = input.trim().replace(/\s+/g, '');
  try {
    if (/^[0-9a-fA-F]{64}$/.test(clean)) return q.fromHex(clean);
    const b = q.fromB64(clean);
    if (b.length === 32) return b;
  } catch { /* fallthrough */ }
  throw new Error('A recovery key is 32 bytes, shown as 64 hex characters or base64');
}

export async function recover(addressInput: string, recoveryKeyInput: string, newPassword: string) {
  const { name, address } = parseAddress(addressInput);
  if (newPassword.length < 12) throw new Error('Use a password of at least 12 characters');
  const info = await getInfo(address);
  const recoveryKey = parseRecoveryKey(recoveryKeyInput);
  const start = await call<{ challenge_id: string; challenge: string; server_sig: string; server_pub: string;
    recovery_vault: string; kem_pub: string | null; dsa_pub: string | null }>(address, '/recovery/start', { body: { name } });
  if (start.kem_pub === null || !start.dsa_pub)
    throw new Error('No account with recovery data exists on this server');
  if (!q.verifyServerChallenge(start.server_pub, start.challenge, start.server_sig))
    throw new Error('The server could not prove its identity; recovery aborted');
  const keys = await q.unlockKeys(recoveryKey, start.recovery_vault,
    { kem: q.fromB64(start.kem_pub), dsa: q.fromB64(start.dsa_pub) });
  const signature = q.signRecoveryChallenge(start.challenge, keys);
  const salt = q.newSalt();
  const { auth: newAuth, vaultKey } = await q.passwordKeys(newPassword, salt, address);
  const newRecoveryKey = q.newRecoveryKey();
  const newVault = await q.lockKeys(vaultKey, keys);
  const newRecoveryVault = await q.lockKeys(newRecoveryKey, keys);
  const r = await call<{ token: string }>(address, '/recovery/finish', {
    body: {
      name, challenge_id: start.challenge_id, signature, new_auth: newAuth,
      salt: q.toB64(salt), vault: newVault, recovery_vault: newRecoveryVault,
    },
  });
  const looked = await lookupDirect(address).catch(() => null);
  sessions.set(address, {
    address, canonical: canonicalAddress(address, looked), token: r.token, keys, vaultKey,
    salt, vault: newVault, recoveryVault: newRecoveryVault, bundleRaw: looked?.raw || new Uint8Array(), info,
  });
  void publishPrekeys(address).catch(() => {});
  return { address, fingerprint: q.fingerprint(keys), recoveryKey: q.toB64(newRecoveryKey) };
}

export async function changePassword(address: string, current: string, next: string) {
  if (next.length < 12) throw new Error('Use a password of at least 12 characters');
  const s = need(address);
  const { name } = parseAddress(address);
  const { salt } = await call<{ salt: string }>(address, `/salt/${name}`);
  const old = await q.passwordKeys(current, q.fromB64(salt), address);
  const newSalt = q.newSalt();
  const fresh = await q.passwordKeys(next, newSalt, address);
  const newVault = await q.lockKeys(fresh.vaultKey, s.keys);
  const r = await call<{ token: string }>(address, '/password', {
    token: s.token,
    body: { auth: old.auth, new_auth: fresh.auth, salt: q.toB64(newSalt), vault: newVault },
  });
  s.token = r.token;
  s.vaultKey = fresh.vaultKey;
  s.salt = newSalt;
  s.vault = newVault;
}

export function logout(address: string) {
  const s = sessions.get(address);
  if (s) void call(address, '/logout', { method: 'POST', body: {}, token: s.token }).catch(() => {});
  sessions.delete(address);
  for (const k of cache.keys()) if (k.startsWith(address + '|')) cache.delete(k);
}

// ------------------------------------------------------------ uploads ------
async function uploadBlob(base: string, data: Uint8Array, difficulty: number,
  ticket?: string): Promise<string> {
  const body: Record<string, unknown> = { data: q.toB64(data) };
  if (ticket) {
    body.ticket = ticket;
  } else {
    const expires = Math.floor(Date.now() / 1000) + 300;
    body.pow = { nonce: await solveUploadPow(data, expires, difficulty), expires };
  }
  const r = await callBase<{ cid: string }>(base, '/blobs', {
    body, timeout: 30000,
  });
  if (!verifyCid(r.cid, data)) throw new Error('Server returned a CID that does not match the uploaded data');
  return r.cid;
}
async function uploadBlobs(base: string, items: { cid: string; data: Uint8Array }[],
  token?: string, difficulty = 16) {
  const ticket = token
    ? (await callBase<{ ticket: string }>(base, '/blobs/ticket', { token, body: {} })).ticket
    : undefined;
  for (let i = 0; i < items.length; i += 4) {
    await Promise.all(items.slice(i, i + 4).map((it) => uploadBlob(base, it.data, difficulty, ticket)));
  }
}
const b64ToBytes = (b64: string) => q.fromB64(b64);

// --------------------------------------------------------------- sending ----
export interface OutgoingAttachment { name: string; mime: string; data: Uint8Array }
export interface SendResult { warning?: string; recipients?: string[]; servers?: number }

function bodyChunkCap(info: ServerInfo) {
  return Math.max(16 * 1024, Math.min(64 * 1024, Math.floor((info.max_envelope_bytes - 8000) * 3 / 4)));
}

async function signedEnvelopeFor(
  base: string, info: ServerInfo, token: string | undefined, toName: string,
  envelope: q.Envelope, sender: string, dsaSecret: Uint8Array,
): Promise<void> {
  const expires = Math.floor(Date.now() / 1000) + 300;
  const nonce = await solvePow(toName, envelope, expires, info.pow_difficulty);
  const payload = {
    to: toName, from: sender, envelope,
    pow: { nonce, expires },
    signature: signDelivery(toName, sender, envelope, expires, dsaSecret),
  };
  let lastErr: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      await callBase(base, '/deliver', { token, body: payload, timeout: 15000 });
      return;
    } catch (e) {
      if (e instanceof Error && /already used/i.test(e.message)) return;
      lastErr = e;
      if (attempt === 0) await new Promise((r) => setTimeout(r, 350));
    }
  }
  throw lastErr;
}

export async function send(me: string, toInput: string, subject: string, body: string,
  files: File[] = []): Promise<SendResult> {
  const s = need(me);
  const recipients = [...new Set(toInput.split(/[,;]/).map((x) => x.trim().toLowerCase()).filter(Boolean))];
  if (!recipients.length) throw new Error('Recipient is required');
  if (!subject.trim()) throw new Error('Subject is required');
  if (!body.trim()) throw new Error('Message body is required');
  const parsed = recipients.map(parseAddress);
  const ownInfo = await getInfo(me);
  const maxMessage = Math.min(ownInfo.max_message_bytes, 5_000_000);
  if (new TextEncoder().encode(body).length > maxMessage)
    throw new Error(`Message body is too large (limit ${maxMessage} bytes)`);

  const totalFileBytes = files.reduce((a, f) => a + f.size, 0);
  if (totalFileBytes > ownInfo.max_attachment_bytes)
    throw new Error(`Attachments are too large (limit ${ownInfo.max_attachment_bytes} bytes)`);

  // Encrypt attachments once. The CIDs of ciphertext chunks are deterministic
  // and go inside the signed body, so every copy references identical blobs.
  const attachmentMeta: q.Attachment[] = [];
  const attachmentBlobs: { cid: string; data: Uint8Array }[] = [];
  for (const file of files) {
    if (file.size === 0) continue;
    const data = new Uint8Array(await file.arrayBuffer());
    const enc = await q.encryptAttachment(data);
    const chunks: q.AttachmentChunk[] = enc.chunks.map((c) => {
      const cid = computeCidV0(c.data);
      attachmentBlobs.push({ cid, data: c.data });
      return { cid, nonce: q.toB64(c.nonce) };
    });
    attachmentMeta.push({ name: file.name, mime: file.type || 'application/octet-stream', size: file.size,
      key: q.toB64(enc.key), chunks });
  }
  const blobCids = attachmentBlobs.map((b) => b.cid);
  const baseMessage = {
    from: me, to: '', subject, body, id: crypto.randomUUID(), time: new Date().toISOString(),
    ...(attachmentMeta.length ? { attachments: attachmentMeta } : {}),
  };

  let deliveredAnywhere = 0;
  let usedServers = 0;
  const errors: string[] = [];
  for (const [idx, to] of parsed.entries()) {
    let looked: { keys: q.PublicKeys; servers: string[] };
    let viaChain = false;
    try {
      await getInfo(to.address);
      const home = await lookupKeys(me, to.address);
      const list = await fetchServerList(me, to.address, home.keys);
      looked = { keys: home.keys, servers: list.servers };
    } catch (homeErr) {
      const chain = await lookupViaChain(to.address).catch(() => null);
      if (!chain) {
        const msg = homeErr instanceof Error ? homeErr.message : String(homeErr);
        throw new Error(/not a Q-Mail server|Use a Q-Mail/.test(msg)
          ? 'External email (Gmail, Outlook, SMTP) is not supported by Q-Mail - use a Q-Mail address'
          : msg);
      }
      looked = { keys: chain.keys, servers: chain.servers };
      viaChain = true;
    }
    const pin = checkPin(me, to.address, looked.keys);
    if (pin.changed) throw new KeyChanged(`${to.address}|${pin.fp}`);
    const prekey = await fetchPrekey(me, to.address, looked.keys);
    const message = { ...baseMessage, to: to.address, recipients: parsed.map((p) => p.address) };
    const signed = q.sign(message, s.keys.dsaSecret);
    if (new TextEncoder().encode(JSON.stringify(message)).length > maxMessage)
      throw new Error(`Message with attachments metadata is too large (limit ${maxMessage} bytes)`);

    const targetUrls = [...new Set([serverUrl(to.address), ...looked.servers])];
    let recipientDelivered = false;
    let lastErr: unknown;
    for (const url of targetUrls) {
      const base = urlBase(url);
      try {
        const info = await getInfoBase(base, to.address);
        const cap = bodyChunkCap(info);
        const sealed = await q.sealParts(signed, prekey ? q.fromB64(prekey.kem_pub) : looked.keys.kem, {
          prekey: prekey?.key_id, maxBytes: cap, blobs: blobCids,
        });
        const chunkItems = sealed.extra.map((data) => ({ cid: computeCidV0(data), data }));
        const uniqueChunks = new Set([...chunkItems.map((c) => c.cid), ...blobCids]);
        if (uniqueChunks.size > info.max_chunks)
          throw new Error(`Message needs ${uniqueChunks.size} encrypted chunks; this server allows ${info.max_chunks}`);
        await uploadBlobs(base, [...chunkItems, ...attachmentBlobs], undefined, info.pow_difficulty);
        const env: q.Envelope = { ...sealed.envelope };
        if (chunkItems.length) env.chunks = chunkItems.map((c) => c.cid);
        await signedEnvelopeFor(base, info, undefined, to.name, env, me, s.keys.dsaSecret);
        recipientDelivered = true;
        usedServers++;
        deliveredAnywhere++;
      } catch (e) {
        lastErr = e;
        const status = (e as { status?: number }).status;
        // A limits rejection (400/413/507) is not one node being down; report it directly.
        if (status && [400, 413, 507].includes(status)) throw e;
      }
    }
    if (!recipientDelivered) {
      const reason = lastErr instanceof Error ? lastErr.message : 'all listed servers failed';
      errors.push(`${parsed[idx].address}: ${reason}`);
      if (viaChain) errors.push('(tried backup servers from the signed on-chain server list)');
    }
  }
  if (!deliveredAnywhere) throw new Error(`Could not deliver: ${errors.join('; ') || 'unknown error'}`);

  // Copy in our own Sent folder, encrypted to our identity key.
  let warning: string | undefined;
  try {
    const sentMessage = { ...baseMessage, to: parsed.map((p) => p.address).join(', '), recipients: parsed.map((p) => p.address) };
    const signedSent = q.sign(sentMessage, s.keys.dsaSecret);
    const sealed = await q.sealParts(signedSent, s.keys.kem, {
      maxBytes: bodyChunkCap(ownInfo), blobs: blobCids,
    });
    const chunkItems = sealed.extra.map((data) => ({ cid: computeCidV0(data), data }));
    const uniqueChunks = new Set([...chunkItems.map((c) => c.cid), ...blobCids]);
    if (uniqueChunks.size > ownInfo.max_chunks)
      throw new Error(`Message needs ${uniqueChunks.size} encrypted chunks; this server allows ${ownInfo.max_chunks}`);
    const ownBase = parseAddress(me).base;
    await uploadBlobs(ownBase, [...chunkItems, ...attachmentBlobs], s.token, ownInfo.pow_difficulty);
    const env: q.Envelope = { ...sealed.envelope };
    if (chunkItems.length) env.chunks = chunkItems.map((c) => c.cid);
    await call(me, '/sent', { token: s.token, body: { envelope: env, recipients: parsed.map((p) => p.address) } });
  } catch (e) {
    if (e instanceof AuthError) throw e;
    warning = `Delivered, but the copy for your Sent folder could not be saved: ${e instanceof Error ? e.message : 'unknown error'}`;
  }
  if (errors.length) warning = `Some recipients could not be delivered: ${errors.join('; ')}`;
  return { warning, recipients: parsed.map((p) => p.address), servers: usedServers };
}

// ---------------------------------------------------------------- reading ---
interface Row { id: number; folder: 'inbox' | 'sent' | 'requests'; cid: string; is_read: number; created_at: string }
interface MailPayload { cid: string; raw: string; envelope: q.Envelope }

async function fetchVerifiedBlock(s: Session, cid: string, pathPrefix = '/blobs/'): Promise<Uint8Array> {
  const r = await call<{ cid: string; raw: string }>(s.address, `${pathPrefix}${cid}`, { token: s.token });
  const bytes = b64ToBytes(r.raw);
  if (r.cid !== cid || !verifyCid(cid, bytes))
    throw new Error(`Block ${cid} failed CID verification`);
  return bytes;
}

async function rearchive(s: Session, row: Row, opened: q.Opened, keptBlobCids: string[]) {
  const info = await getInfo(s.address);
  const sealed = await q.sealParts({ payload: opened.payload, signature: opened.signature }, s.keys.archiveKem, {
    maxBytes: bodyChunkCap(info), blobs: keptBlobCids,
  });
  const chunkItems = sealed.extra.map((data) => ({ cid: computeCidV0(data), data }));
  const newEnv: q.Envelope = { ...sealed.envelope };
  if (chunkItems.length) newEnv.chunks = chunkItems.map((c) => c.cid);
  await uploadBlobs(parseAddress(s.address).base, chunkItems, s.token, info.pow_difficulty);
  const r = await call<{ cid: string }>(s.address, `/mail/${row.id}/rearchive`, {
    token: s.token, body: { envelope: newEnv },
  });
  // Old body/unused chunk references were dropped and unpinned by the server.
  return r.cid;
}

async function openRow(s: Session, row: Row): Promise<Email> {
  const blank: Email = { id: String(row.id), cid: row.cid, folder: row.folder, time: row.created_at,
    read: !!row.is_read, encrypted: true, verified: false, from: '', subject: '', preview: '' };
  const withheld = (from: string, note: string): Email =>
    ({ ...blank, from, to: s.address, subject: '(unavailable)', preview: note, body: note });
  let env: q.Envelope;
  let opened: q.Opened;
  let used: q.UsedKey;
  try {
    const payload = await call<MailPayload>(s.address, `/mail/${row.id}`, { token: s.token });
    const raw = b64ToBytes(payload.raw);
    if (payload.cid !== row.cid || !verifyCid(row.cid, raw))
      throw new Error('Message block does not match its CID');
    env = JSON.parse(new TextDecoder().decode(raw)) as q.Envelope;
    const extra: Uint8Array[] = [];
    for (const cid of env.chunks || []) extra.push(await fetchVerifiedBlock(s, cid));
    const res = await q.openAuto(env, s.keys, extra);
    opened = res.opened;
    used = res.used;
  } catch (e) {
    if (e instanceof AuthError) throw e;
    return { ...withheld('(unknown sender)', 'This message could not be fetched, verified or decrypted.'), retry: true };
  }
  const m = opened.message;
  const extraFields = m as typeof m & { recipients?: string[] };
  try {
    const mine = row.folder === 'sent';
    const myAddresses = new Set([s.address, s.canonical]);
    if (mine ? !myAddresses.has(m.from) : !myAddresses.has(m.to))
      return withheld('(unknown sender)', 'This message was not addressed to this mailbox.');
    const sender = parseAddress(m.from).address;
    if (sender !== m.from) return withheld('(unknown sender)', 'Invalid sender address.');
    const keys = myAddresses.has(sender) ? s.keys : (await lookupKeys(s.address, sender)).keys;
    if (!q.verify(opened, keys.dsa))
      return withheld(m.from, 'Signature check failed: this message may be forged. Content withheld.');
    if (!mine) {
      const pin = checkPin(s.address, sender, keys);
      if (pin.changed)
        return { ...withheld(m.from, `The key for ${m.from} has changed (now ${pin.fp}). Confirm it with them, then send them a message to accept it.`), retry: true };
    }

    // Attachments: every chunk is fetched, CID-verified, then AES-GCM decrypted.
    const attachments: EmailAttachment[] = [];
    for (const att of m.attachments || []) {
      if (att.size > 25_000_000) throw new Error('Attachment too large');
      const parts: Uint8Array[] = [];
      let total = 0;
      for (const c of att.chunks) {
        const ct = await fetchVerifiedBlock(s, c.cid);
        const plain = await q.decryptAttachmentChunk(att.key, c.nonce, ct);
        total += plain.length;
        if (total > att.size || total > 25_000_000) throw new Error('Attachment size mismatch');
        parts.push(plain);
      }
      if (total !== att.size) throw new Error('Attachment is incomplete');
      const data = new Uint8Array(total);
      let off = 0;
      for (const p of parts) { data.set(p, off); off += p.length; }
      attachments.push({ name: att.name, mime: att.mime, size: att.size, data });
    }

    // After a successful open, move the stored copy to the archive key and
    // unpin the original envelope so later reads do not keep the old ciphertext.
    let cid = row.cid;
    if (used !== 'archive') {
      const attCids = (m.attachments || []).flatMap((a) => a.chunks.map((c) => c.cid));
      const kept = [...new Set([...(env.blobs || []), ...attCids])];
      try { cid = await rearchive(s, row, opened, kept); } catch { /* next open retries */ }
    }

    const preview = m.body.length > 90 ? m.body.slice(0, 90) + '…' : m.body;
    return { ...blank, cid, verified: true, from: m.from, to: m.to, subject: m.subject, body: m.body,
      preview, messageId: m.id, senderFingerprint: q.fingerprint(keys),
      recipients: extraFields.recipients, attachments: attachments.length ? attachments : undefined,
      attachment: attachments.length > 0 };
  } catch (e) {
    if (e instanceof AuthError) throw e;
    return { ...withheld(m.from, e instanceof Error && /Attachment/.test(e.message)
      ? `Attachment could not be verified: ${e.message}` : 'The sender\'s server cannot be reached, so the signature is not checked yet.'), retry: true };
  }
}

// ------------------------------------------------------- sync / outbox ------
interface PendingOp { cid: string; is_read?: boolean; deleted?: boolean; folder?: string; updated_at: number }
const pendingKey = (me: string) => `qmail-sync-pending|${me}`;
function readPending(me: string): PendingOp[] {
  try { return JSON.parse(localStorage.getItem(pendingKey(me)) || '[]') as PendingOp[]; } catch { return []; }
}
function writePending(me: string, ops: PendingOp[]) {
  try { localStorage.setItem(pendingKey(me), JSON.stringify(ops)); } catch { /* ignore */ }
}
export function queueOp(me: string, op: PendingOp) {
  const ops = readPending(me).filter((o) => o.cid !== op.cid);
  ops.push(op);
  writePending(me, ops);
}
export async function flushSync(me: string) {
  const ops = readPending(me);
  if (!ops.length) return;
  const s = need(me);
  try {
    await call(me, '/sync', { token: s.token, body: { ops }, timeout: 10000 });
    const remaining = readPending(me).filter((o) => !ops.some((x) => x.cid === o.cid && x.updated_at === o.updated_at));
    writePending(me, remaining);
  } catch (e) {
    if (e instanceof AuthError) throw e;
  }
}

export async function fetchMail(me: string) {
  const s = need(me);
  await flushSync(me);
  const rows: Row[] = [];
  let before: string | null = null;
  for (let page = 0; page < 200; page++) {
    const qs: string = `?limit=100${before ? `&before=${before}` : ''}`;
    const r: { items: Row[]; nextCursor: string | null } = await call<{ items: Row[]; nextCursor: string | null }>(me, `/mail${qs}`, { token: s.token });
    rows.push(...r.items);
    before = r.nextCursor;
    if (!before) break;
  }
  // Catch up read state and delete tombstones after any downtime / from other devices.
  let syncRows: { cid: string; is_read: number; deleted: number; updated_at: number }[] = [];
  try {
    syncRows = (await call<{ items: typeof syncRows }>(me, '/sync', { token: s.token })).items;
  } catch (e) {
    if (e instanceof AuthError) throw e;
  }
  const deletedCids = new Set(syncRows.filter((r) => r.deleted).map((r) => r.cid));
  const readByCid = new Map(syncRows.map((r) => [r.cid, r.is_read]));
  const liveRows = rows.filter((r) => !deletedCids.has(r.cid));
  const seen = new Set<string>();
  const out: { inbox: Email[]; sent: Email[]; requests: Email[] } = { inbox: [], sent: [], requests: [] };
  liveRows.sort((a, b) => a.id - b.id);
  const opened = await Promise.all(liveRows.map(async (row) => {
    const key = `${me}|${row.id}`;
    let mail = cache.get(key);
    if (!mail) {
      mail = await openRow(s, row);
      if (!mail.retry) cache.set(key, mail);
    }
    return mail;
  }));
  for (const [i, row] of liveRows.entries()) {
    const mail = opened[i];
    const unique = `${row.folder}|${mail.from}|${mail.messageId ?? row.id}`;
    if (seen.has(unique)) continue;
    seen.add(unique);
    const read = readByCid.has(row.cid) ? !!readByCid.get(row.cid) : !!row.is_read;
    const folder = row.folder === 'requests' ? 'requests' : row.folder;
    out[folder].unshift({ ...mail, read });
  }
  return out;
}

export async function acceptRequest(me: string, id: string, sender?: string) {
  await call(me, `/mail/${id}/accept`, { token: need(me).token, body: sender ? { sender } : {} });
  for (const k of cache.keys()) if (k === `${me}|${id}`) cache.delete(k);
}

export async function markRead(me: string, id: string) {
  const s = need(me);
  const cached = cache.get(`${me}|${id}`);
  try {
    await call(me, `/mail/${id}/read`, { method: 'POST', body: {}, token: s.token });
  } catch (e) {
    if (e instanceof OfflineError && cached?.cid) queueOp(me, { cid: cached.cid, is_read: true, updated_at: Date.now() / 1000 });
    else if (e instanceof AuthError) throw e;
  }
}

export async function deleteEmail(me: string, id: string) {
  const s = need(me);
  const cached = cache.get(`${me}|${id}`);
  try {
    await call(me, `/mail/${id}`, { method: 'DELETE', token: s.token });
  } catch (e) {
    if (e instanceof OfflineError && cached?.cid) {
      queueOp(me, { cid: cached.cid, deleted: true, updated_at: Date.now() / 1000 });
    } else throw e;
  }
  cache.delete(`${me}|${id}`);
}

// --------------------------------------------- optional extras for the UI ---
export async function getBlocks(me: string) {
  return (await call<{ items: { sender: string; created_at: string }[] }>(me, '/blocks', { token: need(me).token })).items;
}
export async function blockSender(me: string, sender: string) {
  await call(me, '/blocks', { token: need(me).token, body: { sender } });
}
export async function unblockSender(me: string, sender: string) {
  await call(me, `/blocks/${encodeURIComponent(sender)}`, { method: 'DELETE', token: need(me).token });
}
