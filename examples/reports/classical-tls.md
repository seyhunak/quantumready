# Quantum Readiness Report: `examples/classical-tls`

Generated 2026-12-03T17:02:07+00:00 by [QuantumReady](https://github.com/seyhunak/quantumready) v0.1.1.

## Score: **10/100** (grade F) — High exposure

| Metric | Value |
| --- | --- |
| Files scanned | 5 |
| Findings | 28 |
| Critical | 0 |
| High | 21 |
| Medium | 4 |
| Low | 3 |
| Info | 0 |
| Post-quantum cryptography detected | no |

## Cryptographic inventory

| Algorithm | Category | Quantum status | Highest risk | Occurrences | Files |
| --- | --- | --- | --- | ---: | --- |
| ECC | public-key | Quantum-vulnerable | high | 6 | `crypto_demo.py`, `nginx.conf`, `openssl.cnf`, `server.go` |
| RSA | public-key | Quantum-vulnerable | high | 3 | `crypto_demo.py`, `server.go` |
| TLS groups | key-exchange | Quantum-vulnerable | high | 3 | `nginx.conf`, `openssl.cnf`, `server.go` |
| ECDH | key-exchange | Quantum-vulnerable | high | 2 | `crypto_demo.py`, `server.go` |
| TLS | protocol | Insecure today | high | 2 | `nginx.conf`, `openssl.cnf` |
| X25519 | key-exchange | Quantum-vulnerable | high | 2 | `openssl.cnf`, `server.go` |
| DH | key-exchange | Quantum-vulnerable | high | 1 | `nginx.conf` |
| ECDHE | key-exchange | Quantum-vulnerable | high | 1 | `nginx.conf` |
| RSA | protocol | Quantum-vulnerable | high | 1 | `nginx.conf` |
| ECDSA | signature | Quantum-vulnerable | medium | 2 | `server.go` |
| MD5 | hash | Insecure today | medium | 1 | `crypto_demo.py` |
| TLS | protocol | Quantum-vulnerable | medium | 1 | `server.go` |
| AES-128 | symmetric | Weakened (Grover) | low | 1 | `nginx.conf` |
| PyJWT (RS*/ES* signatures) | library | Review | low | 1 | `requirements.txt` |
| pyca/cryptography (RSA, ECC, DH; PQC via OpenSSL 3.5+ roadmap) | library | Review | low | 1 | `requirements.txt` |

## Priority actions

### 1. Migrate elliptic-curve cryptography to post-quantum algorithms

*6 finding(s), highest risk: **high***

All elliptic curves (P-256, P-384, secp256k1, Curve25519) are broken by Shor's algorithm.

- Classify each use as key agreement or signature.
- Key agreement: adopt hybrid X25519 + ML-KEM-768.
- Signatures: plan for ML-DSA; keep ECDSA/EdDSA only as the classical half of a hybrid.

References: <https://csrc.nist.gov/pubs/fips/203/final>, <https://csrc.nist.gov/pubs/fips/204/final>

### 2. Enable hybrid post-quantum TLS key exchange (X25519MLKEM768)

*5 finding(s), highest risk: **high***

Classical (EC)DHE groups expose recorded TLS traffic to future quantum decryption.

- OpenSSL 3.5+: Groups = X25519MLKEM768:X25519:secp256r1 (openssl.cnf) or ssl_ecdh_curve X25519MLKEM768:X25519; (nginx).
- Go 1.24+: X25519MLKEM768 is on by default; if CurvePreferences is set, list tls.X25519MLKEM768 first.
- Java / Bouncy Castle, rustls, BoringSSL and AWS-LC also support the hybrid group: check your version.
- Keep a classical group as fallback for clients that do not support the hybrid yet.

References: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>

### 3. Replace RSA encryption and key transport with ML-KEM (hybrid)

*3 finding(s), highest risk: **high***

RSA is broken by Shor's algorithm. Data encrypted with RSA today can be recorded and decrypted later (harvest now, decrypt later).

- Inventory where RSA protects data in transit or at rest and how long that data must stay secret.
- For key establishment, move to a hybrid KEM such as X25519 + ML-KEM-768 (FIPS 203).
- In TLS, prefer TLS 1.3 with the X25519MLKEM768 group instead of RSA key transport.
- Hide algorithm choice behind a small interface so it can change without touching callers (crypto agility).

References: <https://csrc.nist.gov/pubs/fips/203/final>, <https://csrc.nist.gov/pubs/ir/8547/ipd>

### 4. Upgrade ECDH / X25519 key agreement to a hybrid with ML-KEM

*3 finding(s), highest risk: **high***

Classical key agreement exposes recorded traffic to future quantum decryption.

- Combine the existing ECDH/X25519 secret with an ML-KEM-768 shared secret through a KDF (see examples/hybrid-pqc).
- Use a vetted implementation: OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+ crypto/mlkem, liboqs, or Bouncy Castle.
- Prioritise channels that carry data with a long secrecy lifetime.

References: <https://csrc.nist.gov/pubs/fips/203/final>, <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>

### 5. Disable SSL 3.0, TLS 1.0 and TLS 1.1

*2 finding(s), highest risk: **high***

These protocol versions are deprecated (RFC 8996) and cannot carry post-quantum key exchange.

- Set the minimum protocol version to TLS 1.2, ideally TLS 1.3.
- Check monitoring for legacy clients before rolling out.

References: <https://www.rfc-editor.org/rfc/rfc8996>

### 6. Remove static RSA key-exchange cipher suites

*1 finding(s), highest risk: **high***

Static RSA key transport has no forward secrecy and is quantum-vulnerable.

- Remove TLS_RSA_WITH_* / AES*-SHA* / DES-CBC3-SHA suites from cipher lists.
- Use TLS 1.3 suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256).

References: <https://www.rfc-editor.org/rfc/rfc8446>

### 7. Replace finite-field Diffie-Hellman with hybrid ML-KEM

*1 finding(s), highest risk: **high***

Finite-field DH is broken by Shor's algorithm and is slower than modern alternatives.

- Remove static DH parameter files and DHE cipher suites where possible.
- Adopt hybrid X25519 + ML-KEM-768 key establishment (TLS 1.3 X25519MLKEM768).

References: <https://csrc.nist.gov/pubs/fips/203/final>, <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>

### 8. Plan migration of ECDSA / EdDSA signatures to ML-DSA

*2 finding(s), highest risk: **medium***

Elliptic-curve signatures can be forged by a quantum attacker.

- Inventory signing keys and the verifiers that depend on them.
- Prototype ML-DSA-65 (FIPS 204) signing and measure signature/key size impact on your protocols.
- Prefer hybrid (composite) signatures during the transition.

References: <https://csrc.nist.gov/pubs/fips/204/final>, <https://csrc.nist.gov/pubs/ir/8547/ipd>

### 9. Replace MD5 and SHA-1 in security contexts

*1 finding(s), highest risk: **medium***

MD5 and SHA-1 are collision-broken. Non-security checksums are acceptable but should be labelled.

- Use SHA-256 or SHA-3 for integrity and signatures; SHA-384+ for long-term assurance.
- Mark legitimate non-security uses explicitly (e.g. hashlib.md5(usedforsecurity=False)).

### 10. Move to TLS 1.3 so hybrid post-quantum key exchange is possible

*1 finding(s), highest risk: **medium***

Hybrid ML-KEM groups are defined for TLS 1.3 only; TLS 1.2 sessions stay classical.

- Enable TLS 1.3 everywhere and make it the preferred version.
- Once clients allow it, set the minimum version to TLS 1.3.

References: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>

### 11. Review cryptographic libraries for PQC support

*2 finding(s), highest risk: **low***

These dependencies provide cryptography; check how they are used and their PQC roadmap.

- Record each library and version in your cryptographic bill of materials (this JSON inventory).
- Check vendor support for ML-KEM / ML-DSA and hybrid TLS, and plan upgrades.

References: <https://openquantumsafe.org/>

### 12. Prefer AES-256 for long-lived data

*1 finding(s), highest risk: **low***

Grover's algorithm roughly halves symmetric security; AES-128 remains acceptable for many uses, but AES-256 is recommended for long-term confidentiality (e.g. CNSA 2.0).

- Use AES-256 for data whose confidentiality must outlast the next decade.

## Findings

### High (21)

| Rule | Finding | Location | Code |
| --- | --- | --- | --- |
| QR-RSA-001 | RSA key generation | `crypto_demo.py:11` | `private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)` |
| QR-RSA-002 | RSA encryption padding (OAEP / PKCS#1 v1.5) | `crypto_demo.py:14` | `padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),` |
| QR-ECC-060 | Named elliptic curve | `crypto_demo.py:19` | `"""Classical ECDH on P-256."""` |
| QR-ECC-001 | Elliptic-curve key generation | `crypto_demo.py:20` | `alice = ec.generate_private_key(ec.SECP256R1())` |
| QR-ECC-001 | Elliptic-curve key generation | `crypto_demo.py:21` | `bob = ec.generate_private_key(ec.SECP256R1())` |
| QR-ECC-003 | ECDH / X25519 key agreement | `crypto_demo.py:22` | `return alice.exchange(ec.ECDH(), bob.public_key())` |
| QR-TLS-001 | Legacy SSL/TLS version enabled | `nginx.conf:11` | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` |
| QR-TLS-003 | Static RSA key-exchange cipher suite | `nginx.conf:12` | `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA:DES-CBC3-SHA;` |
| QR-TLS-004 | (EC)DHE cipher suite (classical key exchange) | `nginx.conf:12` | `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA:DES-CBC3-SHA;` |
| QR-ECC-060 | Named elliptic curve | `nginx.conf:13` | `ssl_ecdh_curve prime256v1;` |
| QR-TLS-005 | TLS key-exchange groups without a post-quantum hybrid | `nginx.conf:13` | `ssl_ecdh_curve prime256v1;` |
| QR-DH-005 | Diffie-Hellman parameters | `nginx.conf:14` | `ssl_dhparam /etc/nginx/tls/dhparam.pem;` |
| QR-TLS-001 | Legacy SSL/TLS version enabled | `openssl.cnf:10` | `MinProtocol = TLSv1` |
| QR-ECC-060 | Named elliptic curve | `openssl.cnf:12` | `Groups = X25519:P-256:P-384` |
| QR-ECC-061 | X25519 / X448 key exchange | `openssl.cnf:12` | `Groups = X25519:P-256:P-384` |
| QR-TLS-005 | TLS key-exchange groups without a post-quantum hybrid | `openssl.cnf:12` | `Groups = X25519:P-256:P-384` |
| QR-RSA-010 | RSA key generation or encryption (crypto/rsa) | `server.go:17` | `if _, err := rsa.GenerateKey(rand.Reader, 2048); err != nil {` |
| QR-ECC-012 | NIST curve (crypto/elliptic) | `server.go:22` | `signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)` |
| QR-ECC-014 | Classical TLS curve preference | `server.go:33` | `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},` |
| QR-ECC-061 | X25519 / X448 key exchange | `server.go:33` | `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},` |
| QR-TLS-005 | TLS key-exchange groups without a post-quantum hybrid | `server.go:33` | `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},` |

### Medium (4)

| Rule | Finding | Location | Code |
| --- | --- | --- | --- |
| QR-HASH-001 | MD5 | `crypto_demo.py:26` | `return hashlib.md5(blob).hexdigest()` |
| QR-ECC-010 | ECDSA (crypto/ecdsa) | `server.go:22` | `signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)` |
| QR-ECC-010 | ECDSA (crypto/ecdsa) | `server.go:27` | `if _, err := ecdsa.SignASN1(rand.Reader, signer, digest[:]); err != nil {` |
| QR-TLS-002 | TLS 1.2 allowed (no post-quantum key exchange) | `server.go:32` | `MinVersion:       tls.VersionTLS12,` |

### Low (3)

| Rule | Finding | Location | Code |
| --- | --- | --- | --- |
| QR-SYM-003 | AES-128 (reduced margin against Grover) | `nginx.conf:12` | `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA:DES-CBC3-SHA;` |
| QR-LIB-PYPI-CRYPTOGRAPHY | Cryptographic dependency: cryptography | `requirements.txt:1` | `cryptography==44.0.0` |
| QR-LIB-PYPI-PYJWT | Cryptographic dependency: pyjwt | `requirements.txt:2` | `pyjwt==2.10.1` |

## Legend

- **Quantum-vulnerable** (`vulnerable`): Broken by a cryptographically relevant quantum computer (Shor's algorithm).
- **Weakened (Grover)** (`weakened`): Security margin reduced by Grover's algorithm; larger parameters recommended.
- **Insecure today** (`classically-broken`): Already insecure today, regardless of quantum computers.
- **Hybrid PQC** (`hybrid`): Classical algorithm combined with a post-quantum algorithm.
- **Quantum-resistant** (`resistant`): Post-quantum or otherwise quantum-resistant.
- **Review** (`unknown`): Cryptographic capability whose exposure depends on how it is used.

_QuantumReady is a static, pattern-based scanner. Findings are leads for review, not a complete security audit._
