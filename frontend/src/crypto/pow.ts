/** Browser proof-of-work matching backend/app/pow.py. */
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { Envelope } from './qmail';

const enc = new TextEncoder();
const DELIVERY_CTX = enc.encode('qmail-deliver');
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const toB64 = (b: Uint8Array) => {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
};

export function canonicalEnvelope(env: Envelope): string {
  const clean: Record<string, unknown> = {
    body_ct: env.body_ct, kem_ct: env.kem_ct, nonce: env.nonce,
  };
  if (env.chunks && env.chunks.length) clean.chunks = env.chunks;
  if (env.blobs && env.blobs.length) clean.blobs = env.blobs;
  if (env.prekey) clean.prekey = env.prekey;
  const sorted: Record<string, unknown> = {};
  for (const k of Object.keys(clean).sort()) sorted[k] = clean[k];
  return JSON.stringify(sorted);
}

export function powChallenge(to: string, env: Envelope, expires: number): string {
  const envHash = hex(sha256(enc.encode(canonicalEnvelope(env))));
  return `qmail-pow-v1\n${to}\n${envHash}\n${expires}`;
}

export function deliveryMessage(to: string, sender: string, env: Envelope, expires: number): Uint8Array {
  const envHash = hex(sha256(enc.encode(canonicalEnvelope(env))));
  return enc.encode(`qmail-deliver-v1\n${to}\n${sender}\n${envHash}\n${expires}`);
}

export function signDelivery(to: string, sender: string, env: Envelope, expires: number,
  dsaSecret: Uint8Array): string {
  return toB64(ml_dsa65.sign(deliveryMessage(to, sender, env, expires), dsaSecret, { context: DELIVERY_CTX }));
}

export function leadingZeroBits(data: Uint8Array): number {
  let bits = 0;
  for (const byte of data) {
    if (byte === 0) { bits += 8; continue; }
    bits += 8 - Math.floor(Math.log2(byte)) - 1;
    break;
  }
  return bits;
}

export async function solvePow(to: string, env: Envelope, expires: number, difficulty: number): Promise<string> {
  const ch = powChallenge(to, env, expires);
  for (let nonce = 0; ; nonce++) {
    const digest = sha256(enc.encode(`${ch}\n${nonce}`));
    if (leadingZeroBits(digest) >= difficulty) return String(nonce);
    if (nonce % 4096 === 0 && nonce > 0) await new Promise((r) => setTimeout(r, 0));
  }
}

export function verifyPow(to: string, env: Envelope, expires: number, nonce: string, difficulty: number): boolean {
  const ch = powChallenge(to, env, expires);
  return leadingZeroBits(sha256(enc.encode(`${ch}\n${nonce}`))) >= difficulty;
}

export function uploadChallenge(data: Uint8Array, expires: number): string {
  return `qmail-upload-pow-v1\n${hex(sha256(data))}\n${expires}`;
}

export async function solveUploadPow(data: Uint8Array, expires: number, difficulty: number): Promise<string> {
  const ch = uploadChallenge(data, expires);
  for (let nonce = 0; ; nonce++) {
    const digest = sha256(enc.encode(`${ch}\n${nonce}`));
    if (leadingZeroBits(digest) >= difficulty) return String(nonce);
    if (nonce % 4096 === 0 && nonce > 0) await new Promise((r) => setTimeout(r, 0));
  }
}

export function verifyUploadPow(data: Uint8Array, expires: number, nonce: string, difficulty: number): boolean {
  const ch = uploadChallenge(data, expires);
  return leadingZeroBits(sha256(enc.encode(`${ch}\n${nonce}`))) >= difficulty;
}
