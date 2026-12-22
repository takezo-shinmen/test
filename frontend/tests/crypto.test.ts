import { describe, expect, it } from 'vitest';
import * as q from '../src/crypto/qmail';
import { parseAddress } from '../src/services/emailService';

const alice = q.generateKeys();
const bob = q.generateKeys();
const message = { from: 'alice@a.test', to: 'bob@b.test', subject: 'Secret', body: 'Meet at 5 pm ✓', id: '1', time: 't' };
const flip = (s: string) => { const b = q.fromB64(s); b[0] ^= 1; return q.toB64(b); };

describe('post-quantum envelope', () => {
  it('uses FIPS 203 / 204 sizes', () => {
    expect([alice.kem.length, alice.kemSecret.length, alice.dsa.length, alice.dsaSecret.length]).toEqual([1184, 2400, 1952, 4032]);
  });

  it('round-trips, verifies and leaves nothing readable', async () => {
    const env = await q.seal(q.sign(message, alice.dsaSecret), bob.kem);
    expect(Object.keys(env).sort()).toEqual(['body_ct', 'kem_ct', 'nonce']);
    expect(atob(env.body_ct)).not.toMatch(/alice|bob|Secret|Meet/);
    const opened = await q.open(env, bob.kemSecret);
    expect(opened.message).toEqual(message);
    expect(q.verify(opened, alice.dsa)).toBe(true);
    expect(q.verify(opened, bob.dsa)).toBe(false);
  });

  it('rejects the wrong reader and any tampering', async () => {
    const env = await q.seal(q.sign(message, alice.dsaSecret), bob.kem);
    await expect(q.open(env, alice.kemSecret)).rejects.toThrow();
    for (const field of ['kem_ct', 'nonce', 'body_ct'] as const)
      await expect(q.open({ ...env, [field]: flip(env[field]) }, bob.kemSecret)).rejects.toThrow();
  });

  it('locks private keys with the password and refuses swapped public keys', async () => {
    const salt = q.newSalt();
    const good = await q.passwordKeys('correct horse battery', salt, 'a@x');
    const vault = await q.lockKeys(good.vaultKey, alice);
    expect((await q.unlockKeys(good.vaultKey, vault, alice)).dsaSecret).toEqual(alice.dsaSecret);
    await expect(q.unlockKeys(good.vaultKey, vault, bob)).rejects.toThrow(/do not match/);
    const bad = await q.passwordKeys('wrong password here', salt, 'a@x');
    await expect(q.unlockKeys(bad.vaultKey, vault, alice)).rejects.toThrow();
  }, 60000);

  it('only accepts strict addresses', () => {
    expect(parseAddress('Bob@Mail.Example.com').base).toBe('https://mail.example.com/api');
    for (const bad of ['bob', 'bob@host/path', 'bob@user@host', '../x@host', 'bob@host?x=1'])
      expect(() => parseAddress(bad)).toThrow();
  });
});

it('binds the login key to the address', async () => {
  const salt = q.newSalt();
  expect((await q.passwordKeys('same password 123', salt, 'a@x')).auth).not.toBe((await q.passwordKeys('same password 123', salt, 'a@y')).auth);
}, 60000);
