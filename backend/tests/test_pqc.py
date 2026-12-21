import pytest
from app import pqc


@pytest.fixture(scope="module")
def keys():
    bob_kem_pub, bob_kem_priv = pqc.generate_kem_keypair()
    alice_dsa_pub, alice_dsa_priv = pqc.generate_dsa_keypair()
    return bob_kem_pub, bob_kem_priv, alice_dsa_pub, alice_dsa_priv


HDR = pqc.canonical_headers(**{"from": "alice@q.io", "to": "bob@q.io", "subject": "Hi"})


def test_key_and_wire_sizes(keys):
    kp, ks, sp, ss = keys
    assert (len(kp), len(ks)) == (1184, 2400)
    assert (len(sp), len(ss)) == (1952, 4032)
    e = pqc.seal(ss, kp, HDR, b"Meet at 5 pm")
    assert (len(e.kem_ct), len(e.nonce), len(e.body_ct), len(e.signature)) == (1088, 12, 28, 3309)


def test_roundtrip(keys):
    kp, ks, sp, ss = keys
    e = pqc.seal(ss, kp, HDR, "Meet at 5 pm ✓".encode())
    assert pqc.open_envelope(sp, ks, e).decode() == "Meet at 5 pm ✓"


def test_nonce_and_ciphertext_differ_each_time(keys):
    kp, _, _, ss = keys
    a, b = pqc.seal(ss, kp, HDR, b"x"), pqc.seal(ss, kp, HDR, b"x")
    assert a.nonce != b.nonce and a.kem_ct != b.kem_ct and a.body_ct != b.body_ct


@pytest.mark.parametrize("field", ["headers", "kem_ct", "nonce", "body_ct", "signature"])
def test_any_tampering_is_rejected(keys, field):
    kp, ks, sp, ss = keys
    e = pqc.seal(ss, kp, HDR, b"Meet at 5 pm")
    raw = bytearray(getattr(e, field)); raw[0] ^= 1
    bad = pqc.Envelope(**{**e.__dict__, field: bytes(raw)})
    with pytest.raises(pqc.CryptoError):
        pqc.open_envelope(sp, ks, bad)


def test_wrong_signer_rejected(keys):
    kp, ks, _, ss = keys
    mallory_pub, _ = pqc.generate_dsa_keypair()
    e = pqc.seal(ss, kp, HDR, b"hi")
    with pytest.raises(pqc.SignatureInvalid):
        pqc.open_envelope(mallory_pub, ks, e)


def test_wrong_recipient_cannot_read(keys):
    kp, _, sp, ss = keys
    _, eve_priv = pqc.generate_kem_keypair()
    e = pqc.seal(ss, kp, HDR, b"secret")
    with pytest.raises(pqc.DecryptionFailed):   # signature is fine; decryption is not
        pqc.open_envelope(sp, eve_priv, e)
