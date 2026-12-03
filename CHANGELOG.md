# Changelog

## 0.1.1 (2026-12-03)

- Findings in test code and fixtures are capped at `low` risk and marked `"in_test": true`, so test certificates and
  `verify=False` in tests no longer dominate the score or fail CI. Use `--full-risk-tests` to keep full risk.
- MD5 / SHA-1 calls explicitly marked `usedforsecurity=False` are no longer reported.
- CI covers Python 3.10–3.14 (3.9 is end-of-life).

## 0.1.0 (2026-12-03)

First public release.

- `quantumready scan` for local paths and GitHub repositories (`https://github.com/...`, `gh:owner/repo@ref`).
- 70+ rules for RSA, ECC, EdDSA, X25519, DH, DSA, TLS protocol and cipher configuration, weak hashes and ciphers,
  committed private keys, and post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, XMSS/LMS, liboqs).
- Hybrid-aware assessment of classical key exchange used alongside ML-KEM.
- Crypto library detection in PyPI, npm, Go, Maven/Gradle, Cargo, RubyGems and NuGet manifests.
- JSON inventory, Markdown and HTML reports, readiness score and prioritised remediation.
- `--fail-on` for CI and a composite GitHub Action.
- Sample classical vs. hybrid PQC projects.
