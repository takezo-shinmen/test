/**
 * All Q-Mail cryptography. It runs in the browser; servers only ever get
 * public keys, ciphertext, and a password-encrypted copy of the private keys.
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
const PAD = 4096; // hides the exact message length

export interface PublicKeys { kem: Bytes; dsa: Bytes }
export interface Keys extends PublicKeys { kemSecret: Bytes; dsaSecret: Bytes }
export interface Envelope { kem_ct: string; nonce: string; body_ct: string }
export interface Message { from: string; to: string; subject: string; body: string; id: string; time: string }
export interface Opened { message: Message; payload: Bytes; signature: Bytes }

export const toB64 = (b: Uint8Array) => {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
};
export const fromB64 = (s: string): Bytes => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const random = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));
const copy = (b: Uint8Array): Bytes => new Uint8Array(b);

const aesKey = (raw: Uint8Array) => crypto.subtle.importKey('raw', copy(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
const gcm = (iv: Bytes) => ({ name: 'AES-GCM', iv, additionalData: CONTEXT });

export function generateKeys(): Keys {
  const kem = ml_kem768.keygen();
  const dsa = ml_dsa65.keygen();
  return { kem: copy(kem.publicKey), kemSecret: copy(kem.secretKey), dsa: copy(dsa.publicKey), dsaSecret: copy(dsa.secretKey) };
}

/** 128-bit identity of a user's two public keys, for comparing out of band. */
export function fingerprint(k: PublicKeys): string {
  const hex = Array.from(sha256(new Uint8Array([...k.kem, ...k.dsa])), (b) => b.toString(16).padStart(2, '0')).join('');
  return hex.slice(0, 32).toUpperCase().match(/.{4}/g)!.join(':');
}

// ------------------------------------------------------------ password ----
export const newSalt = () => random(16);

/** One scrypt run, split into a login key (sent) and a vault key (never sent). */
export async function passwordKeys(password: string, salt: Uint8Array, address: string) {
  // the address is part of the salt, so a login key made for one server is useless on another
  const bound = new Uint8Array([...enc.encode(address), 0, ...salt]);
  const master = await scryptAsync(enc.encode(password.normalize('NFKC')), bound, { N: 2 ** 17, r: 8, p: 1, dkLen: 32 });
  const split = (label: string) => hkdf(sha256, master, undefined, enc.encode(`qmail-v2/${label}`), 32);
  return { auth: toB64(split('auth')), vaultKey: split('vault') };
}

export async function lockKeys(vaultKey: Uint8Array, k: Keys): Promise<string> {
  const iv = random(12);
  const secret = new Uint8Array([...k.kemSecret, ...k.dsaSecret]);
  const ct = new Uint8Array(await crypto.subtle.encrypt(gcm(iv), await aesKey(vaultKey), secret));
  return toB64(new Uint8Array([...iv, ...ct]));
}

export async function unlockKeys(vaultKey: Uint8Array, vault: string, pub: PublicKeys): Promise<Keys> {
  const raw = fromB64(vault);
  const secret = new Uint8Array(
    await crypto.subtle.decrypt(gcm(raw.slice(0, 12)), await aesKey(vaultKey), raw.slice(12)));
  const keys = { ...pub, kemSecret: secret.slice(0, 2400), dsaSecret: secret.slice(2400) };
  // A server must not be able to hand us somebody else's public keys as our own.
  const probe = ml_kem768.encapsulate(pub.kem);
  const same = toB64(ml_kem768.decapsulate(probe.cipherText, keys.kemSecret)) === toB64(probe.sharedSecret);
  const signed = ml_dsa65.verify(ml_dsa65.sign(CONTEXT, keys.dsaSecret), CONTEXT, pub.dsa);
  if (!same || !signed) throw new Error('The server returned public keys that do not match your private keys');
  return keys;
}

// ------------------------------------------------------------ messages ----
/** Sign the message (which names sender and recipient). Reused for both copies. */
export function sign(message: Message, dsaSecret: Uint8Array) {
  const payload = copy(enc.encode(JSON.stringify(message)));
  return { payload, signature: copy(ml_dsa65.sign(payload, dsaSecret, { context: CONTEXT })) };
}

/** Encrypt signature + message to one ML-KEM public key. Nothing is left readable. */
export async function seal(signed: { payload: Bytes; signature: Bytes }, recipientKem: Uint8Array): Promise<Envelope> {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipientKem);
  const size = 4 + 3309 + signed.payload.length;
  const plain = new Uint8Array(Math.ceil(size / PAD) * PAD);
  new DataView(plain.buffer).setUint32(0, signed.payload.length);
  plain.set(signed.signature, 4);
  plain.set(signed.payload, 4 + 3309);
  const nonce = random(12);
  const key = await aesKey(hkdf(sha256, sharedSecret, undefined, CONTEXT, 32));
  const body = new Uint8Array(await crypto.subtle.encrypt(gcm(nonce), key, plain));
  return { kem_ct: toB64(cipherText), nonce: toB64(nonce), body_ct: toB64(body) };
}

/** Decrypt. The sender is NOT trusted until verify() succeeds. */
export async function open(env: Envelope, kemSecret: Uint8Array): Promise<Opened> {
  const secret = ml_kem768.decapsulate(fromB64(env.kem_ct), kemSecret);
  const key = await aesKey(hkdf(sha256, secret, undefined, CONTEXT, 32));
  const plain = new Uint8Array(await crypto.subtle.decrypt(gcm(fromB64(env.nonce)), key, fromB64(env.body_ct)));
  const length = new DataView(plain.buffer).getUint32(0);
  const signature = plain.slice(4, 4 + 3309);
  const payload = plain.slice(4 + 3309, 4 + 3309 + length);
  const m = JSON.parse(dec.decode(payload)) as Message;
  if (![m.from, m.to, m.subject, m.body, m.id, m.time].every((v) => typeof v === 'string'))
    throw new Error('Malformed message');
  return { message: m, payload, signature };
}

export const verify = (o: Opened, senderDsa: Uint8Array) =>
  ml_dsa65.verify(o.signature, o.payload, senderDsa, { context: CONTEXT });
