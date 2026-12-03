"""Classical-only cryptography as commonly found in application code."""

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def wrap_key_with_rsa(data_key: bytes) -> bytes:
    """Encrypt a data key with RSA-OAEP (harvest-now, decrypt-later exposure)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.public_key().encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def ecdh_shared_secret() -> bytes:
    """Classical ECDH on P-256."""
    alice = ec.generate_private_key(ec.SECP256R1())
    bob = ec.generate_private_key(ec.SECP256R1())
    return alice.exchange(ec.ECDH(), bob.public_key())


def legacy_fingerprint(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()
