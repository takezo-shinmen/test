import * as q from '../crypto/qmail';
import type { Email } from '../types';

/** name@host[:port] - strict, because the host part becomes a URL. */
const ADDRESS = /^([a-z0-9][a-z0-9._-]{0,31})@([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::\d{1,5})?)$/;

export function parseAddress(address: string) {
  const m = ADDRESS.exec(address.trim().toLowerCase());
  if (!m) throw new Error('Use an address like name@server (for example alice@localhost:8000)');
  const [, name, host] = m;
  const local = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
  return { name, host, address: `${name}@${host}`, base: `${local ? 'http' : 'https'}://${host}/api` };
}

export class AuthError extends Error {}
export class KeyChanged extends Error {}

/** Private keys and tokens live only in memory: a reload means logging in again. */
interface Session { address: string; token: string; keys: q.Keys; vaultKey: Uint8Array }
const sessions = new Map<string, Session>();
const cache = new Map<string, Email>();

const need = (address: string) => {
  const s = sessions.get(address);
  if (!s) throw new AuthError('Please log in again');
  return s;
};

async function call<T>(address: string, path: string, init: { method?: string; body?: unknown; token?: string; timeout?: number } = {}): Promise<T> {
  const { base, host } = parseAddress(address);
  let res: Response;
  try {
    res = await fetch(base + path, {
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
    throw new Error(`Cannot reach the Q-Mail server at ${host}`);
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message = typeof data.detail === 'string' ? data.detail : `Server error ${res.status}`;
    if (res.status === 401 && init.token) throw new AuthError(message);
    throw new Error(message);
  }
  return data as T;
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

async function lookup(address: string): Promise<q.PublicKeys> {
  const { name } = parseAddress(address);
  const r = await call<{ kem_pub: string; dsa_pub: string }>(address, `/users/${name}`);
  return { kem: q.fromB64(r.kem_pub), dsa: q.fromB64(r.dsa_pub) };
}

const senderKeys = new Map<string, { at: number; ok: boolean; p: Promise<q.PublicKeys> }>();
const isLocal = (host: string) => /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);

/** Sender lookups: short timeout, cached (failures too), and a remote sender can never make us call localhost. */
function lookupSender(me: string, sender: string): Promise<q.PublicKeys> {
  const hit = senderKeys.get(sender);
  if (hit && Date.now() - hit.at < (hit.ok ? 300_000 : 60_000)) return hit.p;
  const { name, host } = parseAddress(sender);
  const blocked = isLocal(host) && !isLocal(parseAddress(me).host);
  const p: Promise<q.PublicKeys> = blocked
    ? Promise.reject(new Error('blocked'))
    : call<{ kem_pub: string; dsa_pub: string }>(sender, `/users/${name}`, { timeout: 8000 })
        .then((r) => ({ kem: q.fromB64(r.kem_pub), dsa: q.fromB64(r.dsa_pub) }));
  const entry = { at: Date.now(), ok: true, p };
  entry.p.catch(() => { entry.ok = false; });
  senderKeys.set(sender, entry);
  return entry.p;
}

export function checkPin(me: string, them: string, keys: q.PublicKeys) {
  const fp = q.fingerprint(keys);
  const pinned = readPin(me, them);
  if (!pinned) writePin(me, them, fp);
  return { fp, changed: !!pinned && pinned !== fp };
}

// ------------------------------------------------------------- accounts ----
export async function register(addressInput: string, password: string) {
  const { name, host, address } = parseAddress(addressInput);
  if (password.length < 12) throw new Error('Use a password of at least 12 characters');
  const info = await call<{ domain: string }>(address, '/info');
  if (info.domain !== host) throw new Error(`Addresses on this server end with @${info.domain}`);
  const keys = q.generateKeys();
  const salt = q.newSalt();
  const { auth, vaultKey } = await q.passwordKeys(password, salt, address);
  const r = await call<{ token: string }>(address, '/register', {
    body: { name, salt: q.toB64(salt), auth, kem_pub: q.toB64(keys.kem), dsa_pub: q.toB64(keys.dsa), vault: await q.lockKeys(vaultKey, keys) },
  });
  sessions.set(address, { address, token: r.token, keys, vaultKey });
  return { address, fingerprint: q.fingerprint(keys) };
}

export async function login(addressInput: string, password: string) {
  const { name, address } = parseAddress(addressInput);
  const { salt } = await call<{ salt: string }>(address, `/salt/${name}`);
  const { auth, vaultKey } = await q.passwordKeys(password, q.fromB64(salt), address);
  const r = await call<{ token: string; vault: string; kem_pub: string; dsa_pub: string }>(address, '/login', { body: { name, auth } });
  const keys = await q.unlockKeys(vaultKey, r.vault, { kem: q.fromB64(r.kem_pub), dsa: q.fromB64(r.dsa_pub) });
  sessions.set(address, { address, token: r.token, keys, vaultKey });
  return { address, fingerprint: q.fingerprint(keys) };
}

export async function changePassword(address: string, current: string, next: string) {
  if (next.length < 12) throw new Error('Use a password of at least 12 characters');
  const s = need(address);
  const { name } = parseAddress(address);
  const { salt } = await call<{ salt: string }>(address, `/salt/${name}`);
  const old = await q.passwordKeys(current, q.fromB64(salt), address);
  const newSalt = q.newSalt();
  const fresh = await q.passwordKeys(next, newSalt, address);
  const r = await call<{ token: string }>(address, '/password', {
    token: s.token,
    body: { auth: old.auth, new_auth: fresh.auth, salt: q.toB64(newSalt), vault: await q.lockKeys(fresh.vaultKey, s.keys) },
  });
  s.token = r.token;
  s.vaultKey = fresh.vaultKey;
}

export function logout(address: string) {
  const s = sessions.get(address);
  if (s) void call(address, '/logout', { method: 'POST', body: {}, token: s.token }).catch(() => {});
  sessions.delete(address);
  for (const k of cache.keys()) if (k.startsWith(address + '|')) cache.delete(k);
}

// ----------------------------------------------------------------- mail ----
export async function send(me: string, toInput: string, subject: string, body: string) {
  const s = need(me);
  const to = parseAddress(toInput);
  const keys = await lookup(to.address);
  const pin = checkPin(me, to.address, keys);
  if (pin.changed)
    throw new KeyChanged(pin.fp);
  const message: q.Message = { from: me, to: to.address, subject, body, id: crypto.randomUUID(), time: new Date().toISOString() };
  const signed = q.sign(message, s.keys.dsaSecret);
  const theirs = await q.seal(signed, keys.kem);
  const mine = await q.seal(signed, s.keys.kem);
  if (theirs.body_ct.length > 240_000) throw new Error('Message is too long');
  await call(to.address, '/deliver', { body: { to: to.name, envelope: theirs } });
  try {
    await call(me, '/sent', { body: { envelope: mine }, token: s.token });
  } catch {
    return { warning: 'Delivered, but the copy for your Sent folder could not be saved' };
  }
  return {};
}

interface Row { id: number; folder: 'inbox' | 'sent'; cid: string; is_read: number; created_at: string }

async function openRow(s: Session, row: Row): Promise<Email> {
  const blank = { id: String(row.id), folder: row.folder, time: row.created_at, read: !!row.is_read, encrypted: true, verified: false };
  const withheld = (from: string, note: string): Email =>
    ({ ...blank, from, to: s.address, subject: '(unavailable)', preview: note, body: note });
  let opened: q.Opened;
  try {
    opened = await q.open(await call<q.Envelope>(s.address, `/mail/${row.id}`, { token: s.token }), s.keys.kemSecret);
  } catch (e) {
    if (e instanceof AuthError) throw e;
    return { ...withheld('(unknown sender)', 'This message could not be fetched or decrypted.'), retry: true };
  }
  const m = opened.message;
  try {
    const mine = row.folder === 'sent';
    if (mine ? m.from !== s.address : m.to !== s.address) return withheld('(unknown sender)', 'This message was not addressed to this mailbox.');
    const sender = parseAddress(m.from).address;
    if (sender !== m.from) return withheld('(unknown sender)', 'Invalid sender address.');
    const keys = sender === s.address ? s.keys : await lookupSender(s.address, sender);
    if (!q.verify(opened, keys.dsa)) return withheld(m.from, 'Signature check failed: this message may be forged. Content withheld.');
    if (!mine) {
      const pin = checkPin(s.address, sender, keys);
      if (pin.changed)
        return { ...withheld(m.from, `The key for ${m.from} has changed (now ${pin.fp}). Confirm it with them, then send them a message to accept it.`), retry: true };
    }
    const preview = m.body.length > 90 ? m.body.slice(0, 90) + '…' : m.body;
    return { ...blank, verified: true, from: m.from, to: m.to, subject: m.subject, body: m.body, preview, messageId: m.id,
      senderFingerprint: q.fingerprint(keys) };
  } catch {
    return { ...withheld(m.from, 'The sender\'s server cannot be reached, so the signature is not checked yet.'), retry: true };
  }
}

export async function fetchMail(me: string) {
  const s = need(me);
  const rows = await call<Row[]>(me, '/mail', { token: s.token });
  const seen = new Set<string>();
  const out: { inbox: Email[]; sent: Email[] } = { inbox: [], sent: [] };
  rows.sort((a, b) => a.id - b.id);   // oldest first, so a replayed copy is the one dropped
  const opened = await Promise.all(rows.map(async (row) => {
    const key = `${me}|${row.id}`;
    let mail = cache.get(key);
    if (!mail) {
      mail = await openRow(s, row);
      if (!mail.retry) cache.set(key, mail);
    }
    return mail;
  }));
  for (const [i, row] of rows.entries()) {
    const mail = opened[i];
    const unique = `${row.folder}|${mail.from}|${mail.messageId ?? row.id}`;
    if (seen.has(unique)) continue;
    seen.add(unique);
    out[row.folder].unshift({ ...mail, read: !!row.is_read });
  }
  return out;
}

export async function markRead(me: string, id: string) {
  await call(me, `/mail/${id}/read`, { method: 'POST', body: {}, token: need(me).token }).catch(() => {});
}

export async function deleteEmail(me: string, id: string) {
  await call(me, `/mail/${id}`, { method: 'DELETE', token: need(me).token });
  cache.delete(`${me}|${id}`);
}
