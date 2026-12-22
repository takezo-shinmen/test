/**
 * Browser-side IPFS CID verification (sha2-256, dag-pb/UnixFS and raw).
 * A CID is the hash of the content, so verifying downloaded bytes against the
 * expected CID catches a lying server or gateway before we parse or decrypt.
 */
import { sha256 } from '@noble/hashes/sha2.js';

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';

function b58encode(b: Uint8Array): string {
  let n = 0n;
  for (const x of b) n = n * 256n + BigInt(x);
  let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const x of b) { if (x === 0) out = '1' + out; else break; }
  return out;
}

function b58decode(s: string): Uint8Array {
  let n = 0n;
  for (const ch of s) {
    const i = B58.indexOf(ch);
    if (i < 0) throw new Error('Invalid base58');
    n = n * 58n + BigInt(i);
  }
  const bytes: number[] = [];
  while (n > 0n) { bytes.unshift(Number(n & 255n)); n >>= 8n; }
  let zeros = 0;
  for (const ch of s) { if (ch === '1') zeros++; else break; }
  return new Uint8Array([...new Array(zeros).fill(0), ...bytes]);
}

function b32decode(s: string): Uint8Array {
  const out: number[] = [];
  let bits = 0, value = 0;
  for (const ch of s.toLowerCase().replace(/=+$/, '')) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error('Invalid base32');
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}

function varint(n: number): Uint8Array {
  const out: number[] = [];
  while (true) {
    const b = n & 0x7f;
    n >>>= 7;
    out.push(b | (n ? 0x80 : 0));
    if (!n) return new Uint8Array(out);
  }
}

function unixfsBlock(content: Uint8Array): Uint8Array {
  const inner = new Uint8Array([
    0x08, 0x02, 0x12, ...varint(content.length), ...content, 0x18, ...varint(content.length),
  ]);
  return new Uint8Array([0x0a, ...varint(inner.length), ...inner]);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
}

export function computeCidV0(content: Uint8Array): string {
  const digest = sha256(unixfsBlock(content));
  return b58encode(concat(new Uint8Array([0x12, 0x20]), digest));
}

function digestOfCid(cid: string): Uint8Array {
  let mh: Uint8Array;
  if (cid.startsWith('Qm') && cid.length === 46) {
    mh = b58decode(cid);
  } else if (cid.startsWith('b')) {
    const raw = b32decode(cid.slice(1));
    if (raw[0] !== 1) throw new Error('Unsupported CID version');
    let i = 1;
    while (raw[i] & 0x80) i++;
    i++;
    mh = raw.slice(i);
  } else {
    throw new Error('Unsupported CID');
  }
  if (mh.length !== 34 || mh[0] !== 0x12 || mh[1] !== 0x20) throw new Error('Unsupported CID hash');
  return mh.slice(2);
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function verifyCid(cid: string, content: Uint8Array): boolean {
  try {
    if (content.length > 256 * 1024) return false;
    const want = digestOfCid(cid);
    return equal(want, sha256(unixfsBlock(content))) || equal(want, sha256(content));
  } catch {
    return false;
  }
}

export function isCid(cid: string): boolean {
  try { digestOfCid(cid); return true; } catch { return false; }
}
