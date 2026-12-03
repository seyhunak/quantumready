# Quantum Readiness Report: `examples/hybrid-pqc`

Generated 2026-12-03T17:02:07+00:00 by [QuantumReady](https://github.com/seyhunak/quantumready) v0.1.1.

## Score: **94/100** (grade A) — Quantum-ready

| Metric | Value |
| --- | --- |
| Files scanned | 5 |
| Findings | 29 |
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 2 |
| Info | 27 |
| Post-quantum cryptography detected | yes |

## Cryptographic inventory

| Algorithm | Category | Quantum status | Highest risk | Occurrences | Files |
| --- | --- | --- | --- | ---: | --- |
| X25519 | key-exchange | Quantum-vulnerable | low | 1 | `hybrid_kem.py` |
| pyca/cryptography (RSA, ECC, DH; PQC via OpenSSL 3.5+ roadmap) | library | Review | low | 1 | `requirements.txt` |
| ML-KEM | pqc | Quantum-resistant | info | 10 | `hybrid_kem.py`, `nginx.conf`, `openssl.cnf`, `server.go` |
| X25519 | key-exchange | Hybrid PQC | info | 7 | `hybrid_kem.py`, `nginx.conf`, `openssl.cnf`, `server.go` |
| liboqs | pqc | Quantum-resistant | info | 5 | `hybrid_kem.py`, `requirements.txt` |
| Hybrid KEM | key-exchange | Hybrid PQC | info | 3 | `nginx.conf`, `openssl.cnf`, `server.go` |
| ECDH | key-exchange | Hybrid PQC | info | 1 | `server.go` |
| Open Quantum Safe bindings | library | Quantum-resistant | info | 1 | `requirements.txt` |

## Priority actions

### 1. Upgrade ECDH / X25519 key agreement to a hybrid with ML-KEM

*8 finding(s), highest risk: **low***

Classical key agreement exposes recorded traffic to future quantum decryption.

- Combine the existing ECDH/X25519 secret with an ML-KEM-768 shared secret through a KDF (see examples/hybrid-pqc).
- Use a vetted implementation: OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+ crypto/mlkem, liboqs, or Bouncy Castle.
- Prioritise channels that carry data with a long secrecy lifetime.

References: <https://csrc.nist.gov/pubs/fips/203/final>, <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>

### 2. Review cryptographic libraries for PQC support

*1 finding(s), highest risk: **low***

These dependencies provide cryptography; check how they are used and their PQC roadmap.

- Record each library and version in your cryptographic bill of materials (this JSON inventory).
- Check vendor support for ML-KEM / ML-DSA and hybrid TLS, and plan upgrades.

References: <https://openquantumsafe.org/>

### 3. Post-quantum cryptography in use

*16 finding(s), highest risk: **info***

Good: quantum-resistant algorithms are present.

- Use NIST-standardised parameter sets (ML-KEM-768+, ML-DSA-65+).
- Prefer hybrid deployments during the transition and FIPS-validated implementations where required.

References: <https://csrc.nist.gov/pubs/fips/203/final>, <https://csrc.nist.gov/pubs/fips/204/final>, <https://csrc.nist.gov/pubs/fips/205/final>

### 4. Hybrid post-quantum key exchange in use

*3 finding(s), highest risk: **info***

Good: a classical and a post-quantum algorithm are combined.

- Confirm the hybrid group is negotiated in practice (e.g. with a TLS handshake capture).
- Keep the classical fallback until all peers support the hybrid.

References: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>

## Findings

### Low (2)

| Rule | Finding | Location | Code |
| --- | --- | --- | --- |
| QR-ECC-061 | X25519 / X448 key exchange<br>_This file also uses a post-quantum KEM, so this may be the classical half of a hybrid scheme. Verify both secrets are combined._ | `hybrid_kem.py:12` | `from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey` |
| QR-LIB-PYPI-CRYPTOGRAPHY | Cryptographic dependency: cryptography | `requirements.txt:1` | `cryptography>=44` |

### Info (27)

| Rule | Finding | Location | Code |
| --- | --- | --- | --- |
| QR-ECC-061 | X25519 / X448 key exchange<br>_Classical component of a hybrid post-quantum key exchange on the same line._ | `hybrid_kem.py:1` | `"""Hybrid key establishment: X25519 + ML-KEM-768, combined with HKDF.` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `hybrid_kem.py:1` | `"""Hybrid key establishment: X25519 + ML-KEM-768, combined with HKDF.` |
| QR-ECC-061 | X25519 / X448 key exchange<br>_Classical component of a hybrid post-quantum key exchange on the same line._ | `hybrid_kem.py:4` | `X25519 protects against flaws in the new PQC code, ML-KEM protects against` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `hybrid_kem.py:4` | `X25519 protects against flaws in the new PQC code, ML-KEM protects against` |
| QR-PQC-007 | Open Quantum Safe (liboqs) | `hybrid_kem.py:7` | `pip install cryptography liboqs-python` |
| QR-PQC-007 | Open Quantum Safe (liboqs) | `hybrid_kem.py:10` | `import oqs` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `hybrid_kem.py:15` | `KEM_ALGORITHM = "ML-KEM-768"` |
| QR-ECC-061 | X25519 / X448 key exchange<br>_Classical component of a hybrid post-quantum key exchange on the same line._ | `hybrid_kem.py:16` | `INFO = b"quantumready-demo hybrid x25519+mlkem768 v1"` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `hybrid_kem.py:16` | `INFO = b"quantumready-demo hybrid x25519+mlkem768 v1"` |
| QR-PQC-007 | Open Quantum Safe (liboqs) | `hybrid_kem.py:28` | `with oqs.KeyEncapsulation(KEM_ALGORITHM) as client_kem:` |
| QR-PQC-007 | Open Quantum Safe (liboqs) | `hybrid_kem.py:34` | `with oqs.KeyEncapsulation(KEM_ALGORITHM) as server_kem:` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `nginx.conf:2` | `# Requires nginx built against OpenSSL 3.5+ (native ML-KEM support).` |
| QR-ECC-061 | X25519 / X448 key exchange<br>_Classical component of a hybrid post-quantum key exchange on the same line._ | `nginx.conf:13` | `# Hybrid X25519 + ML-KEM-768 first, classical X25519 as fallback for old clients.` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `nginx.conf:13` | `# Hybrid X25519 + ML-KEM-768 first, classical X25519 as fallback for old clients.` |
| QR-ECC-061 | X25519 / X448 key exchange<br>_Classical component of a hybrid post-quantum key exchange on the same line._ | `nginx.conf:14` | `ssl_ecdh_curve X25519MLKEM768:X25519;` |
| QR-PQC-001 | Hybrid post-quantum key exchange | `nginx.conf:14` | `ssl_ecdh_curve X25519MLKEM768:X25519;` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `openssl.cnf:11` | `# OpenSSL 3.5+: hybrid ML-KEM groups first, classical fallback last.` |
| QR-ECC-061 | X25519 / X448 key exchange<br>_Classical component of a hybrid post-quantum key exchange on the same line._ | `openssl.cnf:12` | `Groups = X25519MLKEM768:SecP256r1MLKEM768:X25519` |
| QR-PQC-001 | Hybrid post-quantum key exchange | `openssl.cnf:12` | `Groups = X25519MLKEM768:SecP256r1MLKEM768:X25519` |
| QR-LIB-PYPI-LIBOQS-PYTHON | Cryptographic dependency: liboqs-python | `requirements.txt:2` | `liboqs-python>=0.12` |
| QR-PQC-007 | Open Quantum Safe (liboqs) | `requirements.txt:2` | `liboqs-python>=0.12` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `server.go:5` | `"crypto/mlkem"` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `server.go:12` | `// Standalone ML-KEM-768 (FIPS 203) key, e.g. for application-layer key wrapping.` |
| QR-PQC-002 | ML-KEM / Kyber (FIPS 203) | `server.go:13` | `dk, err := mlkem.GenerateKey768()` |
| QR-ECC-014 | Classical TLS curve preference<br>_Classical component of a hybrid post-quantum key exchange on the same line._ | `server.go:22` | `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},` |
| QR-ECC-061 | X25519 / X448 key exchange<br>_Classical component of a hybrid post-quantum key exchange on the same line._ | `server.go:22` | `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},` |
| QR-PQC-001 | Hybrid post-quantum key exchange | `server.go:22` | `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},` |

## Legend

- **Quantum-vulnerable** (`vulnerable`): Broken by a cryptographically relevant quantum computer (Shor's algorithm).
- **Weakened (Grover)** (`weakened`): Security margin reduced by Grover's algorithm; larger parameters recommended.
- **Insecure today** (`classically-broken`): Already insecure today, regardless of quantum computers.
- **Hybrid PQC** (`hybrid`): Classical algorithm combined with a post-quantum algorithm.
- **Quantum-resistant** (`resistant`): Post-quantum or otherwise quantum-resistant.
- **Review** (`unknown`): Cryptographic capability whose exposure depends on how it is used.

_QuantumReady is a static, pattern-based scanner. Findings are leads for review, not a complete security audit._
