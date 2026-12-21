"""
Run:  python demo.py
Walks through one email step by step, with no server involved, printing the
same table as the design notes. Read this file top to bottom to learn the flow.
"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

from app import pqc

hx = lambda b: b[:8].hex() + "…"
row = lambda label, b, note: print(f"  {label:<16}{len(b):>5} bytes   {hx(b):<19} {note}")

print("\n== Keys, made once per user ==")
bob_pub, bob_priv = ML_KEM_768.keygen()      # Bob's KEM pair: for SECRECY
alice_pub, alice_priv = ML_DSA_65.keygen()   # Alice's DSA pair: for SIGNING
print(f"  Bob   (ML-KEM-768) public {len(bob_pub)} B   private {len(bob_priv)} B   -> secrecy")
print(f"  Alice (ML-DSA-65)  public {len(alice_pub)} B   private {len(alice_priv)} B   -> signing")

print("\n== Alice sends ==")
headers = pqc.canonical_headers(**{"from": "alice@q.io", "to": "bob@q.io", "subject": "Plan"})
secret, kem_ct = ML_KEM_768.encaps(bob_pub)                 # 1. KEM: fresh secret + its ciphertext
aes_key = pqc.derive_aes_key(secret)                        # 2. HKDF: secret -> AES key
nonce = os.urandom(12)                                      # 3. unique nonce
body_ct = AESGCM(aes_key).encrypt(nonce, b"Meet at 5 pm", headers)        # 4. encrypt body
sig = ML_DSA_65.sign(alice_priv, pqc.signed_data(headers, kem_ct, nonce, body_ct), ctx=pqc.PROTOCOL)  # 5. sign
row("shared secret", secret, "never sent")
row("KEM ciphertext", kem_ct, "sent")
row("nonce", nonce, "sent")
row("encrypted body", body_ct, "sent (12 text + 16 tag)")
row("signature", sig, "sent")

print("\n== What travels ==")
print("  [ from/to/subject (readable, signed) | KEM ct 1088 | nonce 12 | body 28 | signature 3309 ]")

print("\n== Bob receives ==")
ok = ML_DSA_65.verify(alice_pub, pqc.signed_data(headers, kem_ct, nonce, body_ct), sig, ctx=pqc.PROTOCOL)
print("  verify(alice_public, data, signature) ->", ok)
secret2 = ML_KEM_768.decaps(bob_priv, kem_ct)
print("  decaps(bob_private, kem_ct) same 32 bytes as Alice's? ->", secret2 == secret)
print("  decrypted ->", AESGCM(pqc.derive_aes_key(secret2)).decrypt(nonce, body_ct, headers).decode())

print("\n== Attacker flips one bit of the encrypted body ==")
bad = bytearray(body_ct); bad[0] ^= 1
print("  signature still valid? ->",
      ML_DSA_65.verify(alice_pub, pqc.signed_data(headers, kem_ct, nonce, bytes(bad)), sig, ctx=pqc.PROTOCOL))
print()
