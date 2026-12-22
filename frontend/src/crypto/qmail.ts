/**
 * All Q-Mail cryptography. It runs in the browser; servers only ever get
 * public keys, ciphertext, and password-encrypted copies of the private keys.
 *
 *   ML-KEM-768 (FIPS 203)  key encapsulation   - in place of RSA encryption
 *   ML-DSA-65  (FIPS 204)  signatures          - in place of RSA signatures
 *   AES-256-GCM, HKDF-SHA256, scrypt
 */
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';

type Bytes = Uint8Array<ArrayBuffer>;
const enc = new TextEncoder();
const dec = new TextDecoder();
const CONTEXT = enc.encode('qmail-v2');
const KEY_BUNDLE_CTX = enc.encode('qmail-key-bundle');
const SERVER_LIST_CTX = enc.encode('qmail-server-list');
const PREKEY_CTX = enc.encode('qmail-prekey');
const SERVER_CHALLENGE_CTX = enc.encode('qmail-server-challenge');
const RECOVERY_CTX = enc.encode('qmail-recovery');
const ATTACHMENT_AAD = enc.encode('qmail-v2-attachment');
const PAD = 4096; // hides the exact message length
export const CHUNK_BYTES = 64 * 1024;
export const ATTACHMENT_CHUNK_BYTES = 48 * 1024;

export interface PublicKeys { kem: Bytes; dsa: Bytes }
export interface Keys extends PublicKeys {
  kemSecret: Bytes; dsaSecret: Bytes; archiveKem: Bytes; archiveKemSecret: Bytes;
}
export interface Envelope {
  kem_ct: string; nonce: string; body_ct: string;
  chunks?: string[]; blobs?: string[]; prekey?: string;
}
export interface AttachmentChunk { cid: string; nonce: string }
export interface Attachment {
  name: string; mime: string; size: number; key: string; chunks: AttachmentChunk[];
}
export interface Message {
  from: string; to: string; subject: string; body: string; id: string; time: string;
  attachments?: Attachment[];
}
export interface Opened { message: Message; payload: Bytes; signature: Bytes }
export type UsedKey = 'identity' | 'prekey' | 'archive';

export const toB64 = (b: Uint8Array) => {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
};
export const fromB64 = (s: string): Bytes => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const fromHex = (s: string): Bytes => new Uint8Array(s.match(/.{2}/g)!.map((x) => parseInt(x, 16)));
export const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const random = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));
const copy = (b: Uint8Array): Bytes => new Uint8Array(b);

const aesKey = (raw: Uint8Array) => crypto.subtle.importKey('raw', copy(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
const gcm = (iv: Bytes, aad: Uint8Array = CONTEXT) => ({ name: 'AES-GCM', iv, additionalData: aad });

function sortJson(v: unknown): string {
  if (Array.isArray(v)) return '[' + v.map(sortJson).join(',') + ']';
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + sortJson(o[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

export function generateKeys(): Keys {
  const kem = ml_kem768.keygen();
  const dsa = ml_dsa65.keygen();
  const archive = ml_kem768.keygen();
  return {
    kem: copy(kem.publicKey), kemSecret: copy(kem.secretKey),
    dsa: copy(dsa.publicKey), dsaSecret: copy(dsa.secretKey),
    archiveKem: copy(archive.publicKey), archiveKemSecret: copy(archive.secretKey),
  };
}

/** 128-bit identity of a user's two public keys, for comparing out of band. */
export function fingerprint(k: PublicKeys): string {
  const hex = Array.from(sha256(new Uint8Array([...k.kem, ...k.dsa])), (b) => b.toString(16).padStart(2, '0')).join('');
  return hex.slice(0, 32).toUpperCase().match(/.{4}/g)!.join(':');
}

// ------------------------------------------------------------ password ----
export const newSalt = () => random(16);
export const newRecoveryKey = () => random(32);

/** One scrypt run, split into a login key (sent) and a vault key (never sent). */
export async function passwordKeys(password: string, salt: Uint8Array, address: string) {
  // The vault key depends only on password + salt so the same encrypted vault can
  // be restored on a backup server. The login key is derived per server host, so
  // a login key captured by one server cannot be replayed to another.
  const master = await scryptAsync(enc.encode(password.normalize('NFKC')), salt, { N: 2 ** 17, r: 8, p: 1, dkLen: 32 });
  const split = (label: string, ikm: Uint8Array = master) => hkdf(sha256, ikm, undefined, enc.encode(label), 32);
  const vaultKey = split('qmail-v2/vault');
  const host = address.split('@')[1] || address;
  const auth = toB64(split(`qmail-v2/auth/${host}`, vaultKey));
  return { auth, vaultKey };
}

/** Separate login key for another server holding the same vault (e.g. backup). */
export function loginKeyFor(vaultKey: Uint8Array, host: string): string {
  return toB64(hkdf(sha256, vaultKey, undefined, enc.encode(`qmail-v2/auth/${host}`), 32));
}

export async function lockKeys(vaultKey: Uint8Array, k: Keys): Promise<string> {
  const iv = random(12);
  const secret = new Uint8Array([...k.kemSecret, ...k.dsaSecret, ...k.archiveKemSecret]);
  const ct = new Uint8Array(await crypto.subtle.encrypt(gcm(iv), await aesKey(vaultKey), secret));
  return toB64(new Uint8Array([...iv, ...ct]));
}

export async function unlockKeys(vaultKey: Uint8Array, vault: string, pub: PublicKeys): Promise<Keys> {
  const raw = fromB64(vault);
  const secret = new Uint8Array(
    await crypto.subtle.decrypt(gcm(raw.slice(0, 12)), await aesKey(vaultKey), raw.slice(12)));
  if (secret.length !== 2400 + 4032 + 2400) throw new Error('Vault has an unexpected size');
  const archiveKemSecret = secret.slice(2400 + 4032);
  const keys = {
    ...pub, kemSecret: secret.slice(0, 2400), dsaSecret: secret.slice(2400, 2400 + 4032),
    archiveKem: ml_kem768.getPublicKey(archiveKemSecret), archiveKemSecret,
  };
  // A server must not be able to hand us somebody else's public keys as our own.
  const probe = ml_kem768.encapsulate(pub.kem);
  const same = toB64(ml_kem768.decapsulate(probe.cipherText, keys.kemSecret)) === toB64(probe.sharedSecret);
  const signed = ml_dsa65.verify(ml_dsa65.sign(CONTEXT, keys.dsaSecret), CONTEXT, pub.dsa);
  if (!same || !signed) throw new Error('The server returned public keys that do not match your private keys');
  return keys;
}

// --------------------------------------------------------- key bundle -----
export function buildKeyBundle(name: string, server: string, k: Keys): Uint8Array {
  const body = {
    v: 1, kem: 'ML-KEM-768', dsa: 'ML-DSA-65', name, server,
    kyber_public_key: toB64(k.kem), dilithium_public_key: toB64(k.dsa),
  };
  const sig = toB64(ml_dsa65.sign(enc.encode(sortJson(body)), k.dsaSecret, { context: KEY_BUNDLE_CTX }));
  return enc.encode(sortJson({ ...body, sig }));
}

export function verifyKeyBundle(raw: Uint8Array): { keys: PublicKeys; name: string; server: string } {
  let j: Record<string, unknown>;
  try { j = JSON.parse(dec.decode(raw)); } catch { throw new Error('Malformed key bundle'); }
  if (j.v !== 1 || typeof j.sig !== 'string' || typeof j.name !== 'string' || typeof j.server !== 'string')
    throw new Error('Malformed key bundle');
  const keys = {
    kem: fromB64(String(j.kyber_public_key)), dsa: fromB64(String(j.dilithium_public_key)),
  };
  if (keys.kem.length !== 1184 || keys.dsa.length !== 1952) throw new Error('Unexpected key sizes');
  const { sig, ...body } = j;
  const ok = ml_dsa65.verify(fromB64(sig), enc.encode(sortJson(body)), keys.dsa, { context: KEY_BUNDLE_CTX });
  if (!ok) throw new Error('Key bundle signature is invalid');
  return { keys, name: j.name, server: j.server };
}

// --------------------------------------------------------- server list ----
export interface ServerList { v: 1; version: number; address: string; servers: string[]; issuedAt: string; sig: string }

export function buildServerList(address: string, servers: string[], version: number, k: Keys): { doc: ServerList; raw: Uint8Array } {
  const body = { v: 1 as const, version, address, servers, issuedAt: new Date().toISOString() };
  const sig = toB64(ml_dsa65.sign(enc.encode(sortJson(body)), k.dsaSecret, { context: SERVER_LIST_CTX }));
  const doc = { ...body, sig };
  return { doc, raw: enc.encode(sortJson(doc)) };
}

export function verifyServerList(raw: Uint8Array, dsaPub: Uint8Array): ServerList {
  let doc: ServerList;
  try { doc = JSON.parse(dec.decode(raw)) as ServerList; } catch { throw new Error('Malformed server list'); }
  if (doc.v !== 1 || !Number.isInteger(doc.version) || doc.version < 1 || !Array.isArray(doc.servers)
      || doc.servers.length === 0 || !doc.servers.every((s) => /^https:\/\/|^http:\/\/(localhost|127\.0\.0\.1)/.test(s))
      || typeof doc.sig !== 'string')
    throw new Error('Malformed server list');
  const { sig, ...body } = doc;
  if (!ml_dsa65.verify(fromB64(sig), enc.encode(sortJson(body)), dsaPub, { context: SERVER_LIST_CTX }))
    throw new Error('Server-list signature is invalid');
  return doc;
}

// ------------------------------------------------------------- prekeys ----
export function derivePrekey(k: Keys, keyId: string): { publicKey: Bytes; secretKey: Bytes } {
  const seed = hkdf(sha256, k.archiveKemSecret, undefined, enc.encode(`qmail-v2/prekey/${keyId}`), 64);
  const kp = ml_kem768.keygen(seed);
  return { publicKey: copy(kp.publicKey), secretKey: copy(kp.secretKey) };
}

export function prekeyMessage(address: string, keyId: string, kemPub: string, expires: number): Uint8Array {
  return enc.encode(`qmail-prekey-v1|${address}|${keyId}|${kemPub}|${expires}`);
}

export function createSignedPrekey(address: string, k: Keys, keyId: string, expires: number) {
  const { publicKey } = derivePrekey(k, keyId);
  const kemPub = toB64(publicKey);
  const signature = toB64(ml_dsa65.sign(prekeyMessage(address, keyId, kemPub, expires), k.dsaSecret, { context: PREKEY_CTX }));
  return { key_id: keyId, kem_pub: kemPub, signature, expires, kem: publicKey };
}

export function verifyPrekey(item: { key_id: string; kem_pub: string; signature: string; expires: number },
  address: string, dsaPub: Uint8Array): boolean {
  try {
    return ml_dsa65.verify(fromB64(item.signature),
      prekeyMessage(address, item.key_id, item.kem_pub, item.expires), dsaPub, { context: PREKEY_CTX });
  } catch { return false; }
}

export function verifyServerChallenge(serverPub: string, challenge: string, signature: string): boolean {
  try {
    return ml_dsa65.verify(fromB64(signature), fromB64(challenge), fromB64(serverPub), { context: SERVER_CHALLENGE_CTX });
  } catch { return false; }
}

export function signRecoveryChallenge(challenge: string, k: Keys): string {
  return toB64(ml_dsa65.sign(fromB64(challenge), k.dsaSecret, { context: RECOVERY_CTX }));
}

// ------------------------------------------------------------ messages ----
export function sign(message: Message, dsaSecret: Uint8Array) {
  const payload = copy(enc.encode(JSON.stringify(message)));
  return { payload, signature: copy(ml_dsa65.sign(payload, dsaSecret, { context: CONTEXT })) };
}

export interface SealedParts { envelope: Envelope; extra: Bytes[] }

/** Encrypt and, if needed, split the ciphertext into chunk-sized pieces. */
export async function sealParts(
  signed: { payload: Bytes; signature: Bytes }, recipientKem: Uint8Array,
  opts: { prekey?: string; maxBytes?: number; blobs?: string[] } = {},
): Promise<SealedParts> {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipientKem);
  const size = 4 + 3309 + signed.payload.length;
  const plain = new Uint8Array(Math.ceil(size / PAD) * PAD);
  new DataView(plain.buffer).setUint32(0, signed.payload.length);
  plain.set(signed.signature, 4);
  plain.set(signed.payload, 4 + 3309);
  const nonce = random(12);
  const key = await aesKey(hkdf(sha256, sharedSecret, undefined, CONTEXT, 32));
  const ct = new Uint8Array(await crypto.subtle.encrypt(gcm(nonce), key, plain));
  const cap = Math.max(16 * 1024, opts.maxBytes ?? CHUNK_BYTES);
  const pieces: Bytes[] = [];
  for (let i = 0; i < ct.length; i += cap) pieces.push(copy(ct.slice(i, i + cap)));
  const envelope: Envelope = {
    kem_ct: toB64(cipherText), nonce: toB64(nonce), body_ct: toB64(pieces[0]),
  };
  if (opts.prekey) envelope.prekey = opts.prekey;
  if (opts.blobs && opts.blobs.length) envelope.blobs = [...new Set(opts.blobs)];
  return { envelope, extra: pieces.slice(1) };
}

export async function seal(signed: { payload: Bytes; signature: Bytes }, recipientKem: Uint8Array): Promise<Envelope> {
  return (await sealParts(signed, recipientKem)).envelope;
}

/** Decrypt. The sender is NOT trusted until verify() succeeds. */
export async function openWith(env: Envelope, kemSecret: Uint8Array, extraChunks: Uint8Array[] = []): Promise<Opened> {
  const secret = ml_kem768.decapsulate(fromB64(env.kem_ct), kemSecret);
  const key = await aesKey(hkdf(sha256, secret, undefined, CONTEXT, 32));
  const pieces = [fromB64(env.body_ct), ...extraChunks];
  const ct = new Uint8Array(pieces.reduce((a, p) => a + p.length, 0));
  let off = 0;
  for (const p of pieces) { ct.set(p, off); off += p.length; }
  const plain = new Uint8Array(await crypto.subtle.decrypt(gcm(fromB64(env.nonce)), key, ct));
  const length = new DataView(plain.buffer).getUint32(0);
  const signature = plain.slice(4, 4 + 3309);
  const payload = plain.slice(4 + 3309, 4 + 3309 + length);
  const m = JSON.parse(dec.decode(payload)) as Message;
  if (![m.from, m.to, m.subject, m.body, m.id, m.time].every((v) => typeof v === 'string'))
    throw new Error('Malformed message');
  if (m.attachments !== undefined && !Array.isArray(m.attachments)) throw new Error('Malformed attachments');
  return { message: m, payload, signature };
}

export const open = (env: Envelope, kemSecret: Uint8Array, extra: Uint8Array[] = []) =>
  openWith(env, kemSecret, extra);

/** Try identity, rotating prekey (derived from the archive key), then archive key. */
export async function openAuto(env: Envelope, k: Keys, extraChunks: Uint8Array[] = []):
  Promise<{ opened: Opened; used: UsedKey }> {
  try { return { opened: await openWith(env, k.kemSecret, extraChunks), used: 'identity' }; } catch { /* next */ }
  if (env.prekey) {
    try {
      const pk = derivePrekey(k, env.prekey);
      return { opened: await openWith(env, pk.secretKey, extraChunks), used: 'prekey' };
    } catch { /* next */ }
  }
  return { opened: await openWith(env, k.archiveKemSecret, extraChunks), used: 'archive' };
}

export const verify = (o: Opened, senderDsa: Uint8Array) =>
  ml_dsa65.verify(o.signature, o.payload, senderDsa, { context: CONTEXT });

// ---------------------------------------------------------- attachments ----
export interface EncryptedAttachmentChunk { data: Bytes; nonce: Bytes }

export async function encryptAttachment(data: Uint8Array, maxChunk = ATTACHMENT_CHUNK_BYTES):
  Promise<{ key: Bytes; chunks: EncryptedAttachmentChunk[] }> {
  const key = random(32);
  const aes = await aesKey(key);
  const chunks: EncryptedAttachmentChunk[] = [];
  for (let i = 0; i < data.length; i += maxChunk) {
    const nonce = random(12);
    const plain = data.slice(i, i + maxChunk);
    const ct = new Uint8Array(await crypto.subtle.encrypt(gcm(nonce, ATTACHMENT_AAD), aes, plain));
    chunks.push({ data: ct, nonce });
  }
  return { key, chunks };
}

export async function decryptAttachmentChunk(keyB64: string, nonceB64: string, ct: Uint8Array): Promise<Uint8Array> {
  const key = await aesKey(fromB64(keyB64));
  return new Uint8Array(await crypto.subtle.decrypt(gcm(fromB64(nonceB64), ATTACHMENT_AAD), key, copy(ct)));
}
