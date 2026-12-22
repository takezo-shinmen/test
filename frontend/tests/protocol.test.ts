import { describe, expect, it } from 'vitest';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import * as q from '../src/crypto/qmail';
import { computeCidV0, isCid, verifyCid } from '../src/crypto/cid';
import {
  canonicalEnvelope, deliveryMessage, powChallenge, signDelivery, solvePow,
  solveUploadPow, verifyPow, verifyUploadPow,
} from '../src/crypto/pow';

const enc = new TextEncoder();
const bob = q.generateKeys();
const alice = q.generateKeys();
const message = { from: 'alice@a.test', to: 'bob@b.test', subject: 'Secret', body: 'chunk me', id: 'm1', time: 't' };

describe('CID verification', () => {
  it('matches the real IPFS UnixFS CID v0 vector', () => {
    const data = enc.encode('hello world\n');
    expect(computeCidV0(data)).toBe('QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o');
    expect(verifyCid('QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o', data)).toBe(true);
    expect(verifyCid('QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o', enc.encode('hello world!\n'))).toBe(false);
    expect(isCid('QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o')).toBe(true);
    expect(isCid('not-a-cid')).toBe(false);
  });
});

describe('proof of work', () => {
  const env: q.Envelope = {
    kem_ct: 'a2Vt', nonce: 'bm9uY2U=', body_ct: 'Ym9keQ==',
    chunks: ['Qm1'], blobs: ['Qm2'], prekey: 'pk-1',
  };

  it('canonicalises the envelope with sorted keys and only non-empty optionals', () => {
    expect(canonicalEnvelope(env)).toBe(
      '{"blobs":["Qm2"],"body_ct":"Ym9keQ==","chunks":["Qm1"],"kem_ct":"a2Vt","nonce":"bm9uY2U=","prekey":"pk-1"}');
    expect(canonicalEnvelope({ kem_ct: 'k', nonce: 'n', body_ct: 'b', chunks: [], blobs: [] }))
      .toBe('{"body_ct":"b","kem_ct":"k","nonce":"n"}');
    expect(powChallenge('bob@b.test', env, 123)).toMatch(/^qmail-pow-v1\nbob@b\.test\n[0-9a-f]{64}\n123$/);
  });

  it('solves and verifies a nonce bound to recipient, envelope and expiry', async () => {
    const expires = 1_900_000_000;
    const nonce = await solvePow('bob@b.test', env, expires, 8);
    expect(verifyPow('bob@b.test', env, expires, nonce, 8)).toBe(true);
    expect(verifyPow('carol@b.test', env, expires, nonce, 8)).toBe(false);
    expect(verifyPow('bob@b.test', { ...env, body_ct: 'eA==' }, expires, nonce, 8)).toBe(false);
    expect(verifyPow('bob@b.test', env, expires + 1, nonce, 8)).toBe(false);
  });

  it('solves upload PoW bound to exact bytes and expiry', async () => {
    const data = enc.encode('encrypted attachment chunk');
    const expires = 1_900_000_000;
    const nonce = await solveUploadPow(data, expires, 8);
    expect(verifyUploadPow(data, expires, nonce, 8)).toBe(true);
    expect(verifyUploadPow(enc.encode('other bytes'), expires, nonce, 8)).toBe(false);
    expect(verifyUploadPow(data, expires + 1, nonce, 8)).toBe(false);
  });

  it('signs a delivery proof bound to recipient, sender, envelope and expiry', () => {
    const expires = 1_900_000_000;
    const sig = q.fromB64(signDelivery('bob@b.test', 'alice@a.test', env, expires, alice.dsaSecret));
    const msg = deliveryMessage('bob@b.test', 'alice@a.test', env, expires);
    const ctx = enc.encode('qmail-deliver');
    expect(ml_dsa65.verify(sig, msg, alice.dsa, { context: ctx })).toBe(true);
    expect(ml_dsa65.verify(sig, deliveryMessage('carol@b.test', 'alice@a.test', env, expires),
      alice.dsa, { context: ctx })).toBe(false);
    expect(ml_dsa65.verify(sig, deliveryMessage('bob@b.test', 'alice@a.test', env, expires + 1),
      alice.dsa, { context: ctx })).toBe(false);
  });
});

describe('signed identity documents', () => {
  it('signs and verifies key bundles and rejects tampering', () => {
    const raw = q.buildKeyBundle('bob', 'b.test', bob);
    const bundle = q.verifyKeyBundle(raw);
    expect(bundle.name).toBe('bob');
    expect(bundle.server).toBe('b.test');
    expect(bundle.keys.kem).toEqual(bob.kem);
    const tampered = enc.encode(JSON.stringify({ ...JSON.parse(new TextDecoder().decode(raw)), name: 'rob' }));
    expect(() => q.verifyKeyBundle(tampered)).toThrow();
  });

  it('signs versioned server lists and rejects tampering', () => {
    const { doc, raw } = q.buildServerList('bob@b.test', ['https://b.test', 'https://backup.b.test'], 2, bob);
    const parsed = q.verifyServerList(raw, bob.dsa);
    expect(parsed).toEqual(doc);
    expect(parsed.version).toBe(2);
    expect(() => q.verifyServerList(raw, alice.dsa)).toThrow();
    const tampered = enc.encode(JSON.stringify({ ...JSON.parse(new TextDecoder().decode(raw)), version: 3 }));
    expect(() => q.verifyServerList(tampered, bob.dsa)).toThrow();
  });

  it('signs rotating prekeys bound to the address and expiry', () => {
    const item = q.createSignedPrekey('bob@b.test', bob, 'pk-1', 1_900_000_000);
    expect(q.verifyPrekey(item, 'bob@b.test', bob.dsa)).toBe(true);
    expect(q.verifyPrekey(item, 'alice@a.test', bob.dsa)).toBe(false);
    expect(q.verifyPrekey({ ...item, key_id: 'pk-2' }, 'bob@b.test', bob.dsa)).toBe(false);
    expect(q.verifyPrekey(item, 'bob@b.test', alice.dsa)).toBe(false);
  });
});

describe('backup-server keys and recovery', () => {
  it('derives one vault key per password/salt but a separate login key per server', async () => {
    const salt = q.newSalt();
    const home = await q.passwordKeys('correct horse battery', salt, 'bob@b.test');
    const backup = await q.passwordKeys('correct horse battery', salt, 'bob@backup.test');
    expect(backup.vaultKey).toEqual(home.vaultKey);
    expect(backup.auth).not.toBe(home.auth);
    expect(q.loginKeyFor(home.vaultKey, 'b.test')).toBe(home.auth);
    expect(q.loginKeyFor(home.vaultKey, 'backup.test')).toBe(backup.auth);
  }, 60000);

  it('signs an opaque server challenge with the identity key', () => {
    const sig = q.signRecoveryChallenge(q.toB64(enc.encode('challenge')), bob);
    expect(sig.length).toBeGreaterThan(100);
    const other = q.signRecoveryChallenge(q.toB64(enc.encode('challenge')), alice);
    expect(sig).not.toBe(other);
  });
});

describe('chunked envelopes, prekeys and archive key', () => {
  it('splits large ciphertext into chunks and reassembles with openAuto', async () => {
    const big = { ...message, body: 'z'.repeat(120_000) };
    const signed = q.sign(big, alice.dsaSecret);
    const sealed = await q.sealParts(signed, bob.kem, { maxBytes: 16 * 1024, blobs: ['QmAtt', 'QmAtt'] });
    expect(sealed.extra.length).toBeGreaterThan(1);
    expect(sealed.envelope.blobs).toEqual(['QmAtt']);
    const opened = await q.openWith(sealed.envelope, bob.kemSecret, sealed.extra);
    expect(opened.message).toEqual(big);
    expect(q.verify(opened, alice.dsa)).toBe(true);
  });

  it('opens with a signed prekey and reports it was used, then with the archive key', async () => {
    const signed = q.sign(message, alice.dsaSecret);
    const prekey = q.createSignedPrekey('bob@b.test', bob, 'pk-7', 1_900_000_000);
    const sealed = await q.sealParts(signed, prekey.kem, { prekey: 'pk-7' });
    const pre = await q.openAuto(sealed.envelope, bob);
    expect(pre.used).toBe('prekey');
    expect(pre.opened.message).toEqual(message);

    const archived = await q.seal(signed, bob.archiveKem);
    const arc = await q.openAuto(archived, bob);
    expect(arc.used).toBe('archive');
    expect(q.verify(arc.opened, alice.dsa)).toBe(true);
    await expect(q.openAuto(archived, alice)).rejects.toThrow();
  });

  it('decrypts attachment chunks and rejects tampering with the key or ciphertext', async () => {
    const plain = enc.encode('attachment bytes '.repeat(4000));
    const encAtt = await q.encryptAttachment(plain, 4096);
    expect(encAtt.chunks.length).toBeGreaterThan(1);
    const parts: Uint8Array[] = [];
    for (const c of encAtt.chunks) {
      parts.push(await q.decryptAttachmentChunk(q.toB64(encAtt.key), q.toB64(c.nonce), c.data));
    }
    const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    expect(out).toEqual(plain);
    const tampered = encAtt.chunks[0].data.slice();
    tampered[0] ^= 1;
    await expect(q.decryptAttachmentChunk(q.toB64(encAtt.key), q.toB64(encAtt.chunks[0].nonce), tampered)).rejects.toThrow();
    await expect(q.decryptAttachmentChunk(q.toB64(alice.kem), q.toB64(encAtt.chunks[0].nonce), encAtt.chunks[0].data)).rejects.toThrow();
  });
});
