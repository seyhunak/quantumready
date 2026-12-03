"""Hybrid key establishment: X25519 + ML-KEM-768, combined with HKDF.

The session key stays secret as long as EITHER algorithm is unbroken:
X25519 protects against flaws in the new PQC code, ML-KEM protects against
a future quantum computer.

    pip install cryptography liboqs-python
"""

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM_ALGORITHM = "ML-KEM-768"
INFO = b"quantumready-demo hybrid x25519+mlkem768 v1"


def combine(classical_secret: bytes, pq_secret: bytes, transcript: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA384(), length=32, salt=transcript, info=INFO).derive(
        classical_secret + pq_secret
    )


def demo() -> None:
    # Client: one classical and one post-quantum key pair.
    client_classical = X25519PrivateKey.generate()
    with oqs.KeyEncapsulation(KEM_ALGORITHM) as client_kem:
        client_pq_public = client_kem.generate_keypair()

        # Server: classical agreement + PQ encapsulation against the client's keys.
        server_classical = X25519PrivateKey.generate()
        server_classical_secret = server_classical.exchange(client_classical.public_key())
        with oqs.KeyEncapsulation(KEM_ALGORITHM) as server_kem:
            ciphertext, server_pq_secret = server_kem.encap_secret(client_pq_public)

        transcript = client_pq_public + ciphertext
        server_key = combine(server_classical_secret, server_pq_secret, transcript)

        # Client: finish both exchanges and derive the same key.
        server_public = X25519PublicKey.from_public_bytes(server_classical.public_key().public_bytes_raw())
        client_classical_secret = client_classical.exchange(server_public)
        client_pq_secret = client_kem.decap_secret(ciphertext)
        client_key = combine(client_classical_secret, client_pq_secret, transcript)

    assert client_key == server_key
    print(f"hybrid session key established ({len(client_key)} bytes)")


if __name__ == "__main__":
    demo()
