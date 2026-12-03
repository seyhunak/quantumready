"""Actionable remediation guidance, keyed by the ``remediation`` field of rules."""

from __future__ import annotations

from typing import Dict, List

NIST_FIPS_203 = "https://csrc.nist.gov/pubs/fips/203/final"
NIST_FIPS_204 = "https://csrc.nist.gov/pubs/fips/204/final"
NIST_FIPS_205 = "https://csrc.nist.gov/pubs/fips/205/final"
NIST_IR_8547 = "https://csrc.nist.gov/pubs/ir/8547/ipd"
IETF_HYBRID_TLS = "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/"
OQS = "https://openquantumsafe.org/"

REMEDIATIONS: Dict[str, dict] = {
    "rsa": {
        "title": "Replace RSA encryption and key transport with ML-KEM (hybrid)",
        "summary": "RSA is broken by Shor's algorithm. Data encrypted with RSA today can be recorded and "
                   "decrypted later (harvest now, decrypt later).",
        "steps": [
            "Inventory where RSA protects data in transit or at rest and how long that data must stay secret.",
            "For key establishment, move to a hybrid KEM such as X25519 + ML-KEM-768 (FIPS 203).",
            "In TLS, prefer TLS 1.3 with the X25519MLKEM768 group instead of RSA key transport.",
            "Hide algorithm choice behind a small interface so it can change without touching callers "
            "(crypto agility).",
        ],
        "references": [NIST_FIPS_203, NIST_IR_8547],
    },
    "rsa-sig": {
        "title": "Plan migration of RSA signatures to ML-DSA / SLH-DSA",
        "summary": "RSA signatures can be forged by a quantum attacker. Signatures are not exposed to "
                   "harvest-now-decrypt-later, but long-lived roots, firmware and code signing keys must "
                   "move early.",
        "steps": [
            "List signing keys by lifetime: root CAs, firmware and code signing first; short-lived tokens last.",
            "Evaluate ML-DSA (FIPS 204) for general use and SLH-DSA (FIPS 205) for long-lived roots.",
            "Track your PKI, HSM and library vendors' support for PQC and composite/hybrid certificates.",
            "Keep RSA keys at 3072 bits or more until the migration is complete.",
        ],
        "references": [NIST_FIPS_204, NIST_FIPS_205, NIST_IR_8547],
    },
    "ecc": {
        "title": "Migrate elliptic-curve cryptography to post-quantum algorithms",
        "summary": "All elliptic curves (P-256, P-384, secp256k1, Curve25519) are broken by Shor's algorithm.",
        "steps": [
            "Classify each use as key agreement or signature.",
            "Key agreement: adopt hybrid X25519 + ML-KEM-768.",
            "Signatures: plan for ML-DSA; keep ECDSA/EdDSA only as the classical half of a hybrid.",
        ],
        "references": [NIST_FIPS_203, NIST_FIPS_204],
    },
    "ecc-kex": {
        "title": "Upgrade ECDH / X25519 key agreement to a hybrid with ML-KEM",
        "summary": "Classical key agreement exposes recorded traffic to future quantum decryption.",
        "steps": [
            "Combine the existing ECDH/X25519 secret with an ML-KEM-768 shared secret through a KDF "
            "(see examples/hybrid-pqc).",
            "Use a vetted implementation: OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+ crypto/mlkem, liboqs, "
            "or Bouncy Castle.",
            "Prioritise channels that carry data with a long secrecy lifetime.",
        ],
        "references": [NIST_FIPS_203, IETF_HYBRID_TLS],
    },
    "ecc-sig": {
        "title": "Plan migration of ECDSA / EdDSA signatures to ML-DSA",
        "summary": "Elliptic-curve signatures can be forged by a quantum attacker.",
        "steps": [
            "Inventory signing keys and the verifiers that depend on them.",
            "Prototype ML-DSA-65 (FIPS 204) signing and measure signature/key size impact on your protocols.",
            "Prefer hybrid (composite) signatures during the transition.",
        ],
        "references": [NIST_FIPS_204, NIST_IR_8547],
    },
    "dh": {
        "title": "Replace finite-field Diffie-Hellman with hybrid ML-KEM",
        "summary": "Finite-field DH is broken by Shor's algorithm and is slower than modern alternatives.",
        "steps": [
            "Remove static DH parameter files and DHE cipher suites where possible.",
            "Adopt hybrid X25519 + ML-KEM-768 key establishment (TLS 1.3 X25519MLKEM768).",
        ],
        "references": [NIST_FIPS_203, IETF_HYBRID_TLS],
    },
    "dsa": {
        "title": "Retire DSA now",
        "summary": "DSA is no longer approved for signature generation (FIPS 186-5) and is quantum-vulnerable.",
        "steps": [
            "Replace DSA keys immediately (Ed25519 or ECDSA as an interim step).",
            "Plan the move to ML-DSA together with other signature migrations.",
        ],
        "references": [NIST_FIPS_204],
    },
    "small-key": {
        "title": "Replace short asymmetric keys",
        "summary": "Keys of 1024 bits or less are within reach of classical attackers today.",
        "steps": [
            "Rotate to at least RSA-3072 / P-256 immediately.",
            "Use the rotation as an opportunity to introduce post-quantum or hybrid algorithms.",
        ],
        "references": [NIST_IR_8547],
    },
    "key-material": {
        "title": "Remove private keys from the repository and rotate them",
        "summary": "Committed private keys must be treated as compromised.",
        "steps": [
            "Revoke and rotate the key, then remove it from the repository and its history.",
            "Store keys in a secret manager or HSM; load them at runtime.",
            "When reissuing, choose algorithms and key sizes that fit your PQC roadmap.",
        ],
        "references": [],
    },
    "tls-legacy": {
        "title": "Disable SSL 3.0, TLS 1.0 and TLS 1.1",
        "summary": "These protocol versions are deprecated (RFC 8996) and cannot carry post-quantum key exchange.",
        "steps": [
            "Set the minimum protocol version to TLS 1.2, ideally TLS 1.3.",
            "Check monitoring for legacy clients before rolling out.",
        ],
        "references": ["https://www.rfc-editor.org/rfc/rfc8996"],
    },
    "tls12": {
        "title": "Move to TLS 1.3 so hybrid post-quantum key exchange is possible",
        "summary": "Hybrid ML-KEM groups are defined for TLS 1.3 only; TLS 1.2 sessions stay classical.",
        "steps": [
            "Enable TLS 1.3 everywhere and make it the preferred version.",
            "Once clients allow it, set the minimum version to TLS 1.3.",
        ],
        "references": [IETF_HYBRID_TLS],
    },
    "tls-rsa-kex": {
        "title": "Remove static RSA key-exchange cipher suites",
        "summary": "Static RSA key transport has no forward secrecy and is quantum-vulnerable.",
        "steps": [
            "Remove TLS_RSA_WITH_* / AES*-SHA* / DES-CBC3-SHA suites from cipher lists.",
            "Use TLS 1.3 suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256).",
        ],
        "references": ["https://www.rfc-editor.org/rfc/rfc8446"],
    },
    "tls-groups": {
        "title": "Enable hybrid post-quantum TLS key exchange (X25519MLKEM768)",
        "summary": "Classical (EC)DHE groups expose recorded TLS traffic to future quantum decryption.",
        "steps": [
            "OpenSSL 3.5+: Groups = X25519MLKEM768:X25519:secp256r1 (openssl.cnf) or "
            "ssl_ecdh_curve X25519MLKEM768:X25519; (nginx).",
            "Go 1.24+: X25519MLKEM768 is on by default; if CurvePreferences is set, list tls.X25519MLKEM768 first.",
            "Java / Bouncy Castle, rustls, BoringSSL and AWS-LC also support the hybrid group: check your version.",
            "Keep a classical group as fallback for clients that do not support the hybrid yet.",
        ],
        "references": [IETF_HYBRID_TLS],
    },
    "cert-verify": {
        "title": "Re-enable certificate verification",
        "summary": "Disabled verification allows trivial man-in-the-middle attacks today.",
        "steps": [
            "Remove verify=False / InsecureSkipVerify / rejectUnauthorized:false.",
            "Trust a private CA bundle explicitly if you use internal certificates.",
        ],
        "references": [],
    },
    "weak-hash": {
        "title": "Replace MD5 and SHA-1 in security contexts",
        "summary": "MD5 and SHA-1 are collision-broken. Non-security checksums are acceptable but should be labelled.",
        "steps": [
            "Use SHA-256 or SHA-3 for integrity and signatures; SHA-384+ for long-term assurance.",
            "Mark legitimate non-security uses explicitly (e.g. hashlib.md5(usedforsecurity=False)).",
        ],
        "references": [],
    },
    "weak-cipher": {
        "title": "Replace legacy ciphers and ECB mode",
        "summary": "DES, 3DES, RC4, Blowfish and ECB mode are insecure today.",
        "steps": [
            "Use AES-256-GCM or ChaCha20-Poly1305 (authenticated encryption).",
            "Re-encrypt stored data that was protected with legacy ciphers.",
        ],
        "references": [],
    },
    "aes128": {
        "title": "Prefer AES-256 for long-lived data",
        "summary": "Grover's algorithm roughly halves symmetric security; AES-128 remains acceptable for many "
                   "uses, but AES-256 is recommended for long-term confidentiality (e.g. CNSA 2.0).",
        "steps": [
            "Use AES-256 for data whose confidentiality must outlast the next decade.",
        ],
        "references": [],
    },
    "library-review": {
        "title": "Review cryptographic libraries for PQC support",
        "summary": "These dependencies provide cryptography; check how they are used and their PQC roadmap.",
        "steps": [
            "Record each library and version in your cryptographic bill of materials (this JSON inventory).",
            "Check vendor support for ML-KEM / ML-DSA and hybrid TLS, and plan upgrades.",
        ],
        "references": [OQS],
    },
    "deprecated-lib": {
        "title": "Replace unmaintained cryptography libraries",
        "summary": "Unmaintained libraries will not receive security fixes or post-quantum algorithms.",
        "steps": [
            "Python: replace pycrypto with cryptography or pycryptodome.",
            "JavaScript: replace crypto-js with WebCrypto or Node.js crypto.",
        ],
        "references": [],
    },
    "pqc-hybrid": {
        "title": "Hybrid post-quantum key exchange in use",
        "summary": "Good: a classical and a post-quantum algorithm are combined.",
        "steps": [
            "Confirm the hybrid group is negotiated in practice (e.g. with a TLS handshake capture).",
            "Keep the classical fallback until all peers support the hybrid.",
        ],
        "references": [IETF_HYBRID_TLS],
    },
    "pqc": {
        "title": "Post-quantum cryptography in use",
        "summary": "Good: quantum-resistant algorithms are present.",
        "steps": [
            "Use NIST-standardised parameter sets (ML-KEM-768+, ML-DSA-65+).",
            "Prefer hybrid deployments during the transition and FIPS-validated implementations where required.",
        ],
        "references": [NIST_FIPS_203, NIST_FIPS_204, NIST_FIPS_205],
    },
}


def get(key: str) -> dict:
    return REMEDIATIONS.get(key, {"title": key, "summary": "", "steps": [], "references": []})


def keys() -> List[str]:
    return sorted(REMEDIATIONS)
