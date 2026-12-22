/** Browser proof-of-work matching backend/app/pow.py. */
import { sha256 } from '@noble/hashes/sha2.js';
import type { Envelope } from './qmail';

const enc = new TextEncoder();
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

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
