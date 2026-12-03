# QuantumReady

**The open-source toolkit for discovering, assessing, and migrating cryptographic infrastructure to the post-quantum era.**

[![CI](https://github.com/seyhunak/quantumready/actions/workflows/ci.yml/badge.svg)](https://github.com/seyhunak/quantumready/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
[![Built with Claude](https://img.shields.io/badge/built%20with-Claude-D97757)](#built-with-claude)

A large enough quantum computer will break RSA, elliptic-curve cryptography and Diffie-Hellman.
Traffic recorded today can be decrypted later ("harvest now, decrypt later"), and NIST plans to
deprecate these algorithms by 2030 and disallow them by 2035 ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd)).
Migration starts with knowing where your cryptography is. QuantumReady finds it.

```console
$ quantumready scan examples/classical-tls
QuantumReady 0.1.0 — examples/classical-tls

  Readiness score : 10/100 (grade F) — High exposure
  Files scanned   : 5
  Findings        : 28  high=21  medium=4  low=3
  Post-quantum    : not detected

  Cryptographic inventory
    HIGH     ECC                                Quantum-vulnerable   x6
    HIGH     RSA                                Quantum-vulnerable   x3
    HIGH     TLS groups                         Quantum-vulnerable   x3
    ...
```

## What v0.1 does

- **Scans a GitHub repository or a local project**: `quantumready scan ./app` or `quantumready scan https://github.com/owner/repo`.
- **Identifies RSA, ECC, DH, DSA, TLS and cryptographic library usage** across Python, JavaScript/TypeScript, Go, Java/Kotlin, C#, Rust, Ruby, PHP, C/C++, shell, nginx/OpenSSL configs, YAML, Terraform and dependency manifests.
- **Detects quantum-vulnerable key exchange and signatures**, plus things that are broken today (TLS 1.0, static RSA suites, MD5/SHA-1, 3DES/RC4, disabled certificate verification, committed private keys).
- **Recognises post-quantum and hybrid cryptography** (ML-KEM, ML-DSA, SLH-DSA, `X25519MLKEM768`, liboqs, …) and understands that the X25519 inside a hybrid group is not a problem.
- **Generates a machine-readable JSON inventory**, a lightweight cryptographic bill of materials ([schema](schema/inventory-v1.schema.json)).
- **Produces Markdown and HTML quantum-readiness reports** with a 0–100 score and grade.
- **Provides actionable remediation**: prioritised steps with references to FIPS 203/204/205 and the IETF hybrid TLS draft.
- **Includes sample projects** demonstrating [classical](examples/classical-tls) vs. [hybrid PQC](examples/hybrid-pqc) configurations.

Pure Python standard library: no dependencies, nothing sent anywhere. GitHub scans use a shallow `git clone` into a temporary directory that is deleted afterwards.

## Install

```bash
pip install git+https://github.com/seyhunak/quantumready
```

Or from a checkout: `pip install .` (Python 3.10+). You can also run it without installing: `python -m quantumready`.

## Usage

```bash
# Scan a local project and print a summary
quantumready scan path/to/project

# Scan a GitHub repository (optionally a branch or tag)
quantumready scan https://github.com/owner/repo
quantumready scan gh:owner/repo@v2.1.0

# Write the JSON inventory and the reports
quantumready scan . --json inventory.json --markdown report.md --html report.html

# JSON to stdout, for piping into jq or other tools
quantumready scan . --json - | jq '.summary'

# Fail CI when anything high or critical is found
quantumready scan . --fail-on high

# List the detection rules
quantumready rules
```

| Option | Description |
| --- | --- |
| `--json FILE` / `--markdown FILE` / `--html FILE` | Write reports (`-` = stdout) |
| `--format text\|json\|markdown\|html` | What to print to stdout (default `text`) |
| `--fail-on low\|medium\|high\|critical` | Exit with status 1 when a finding reaches this risk |
| `--exclude GLOB` | Skip paths (repeatable). A `.quantumreadyignore` file at the root works the same way |
| `--include-docs` | Also scan Markdown and text files |
| `--full-risk-tests` | Keep full risk for findings in test code and fixtures (lowered to `low` by default) |

Exit codes: `0` success, `1` `--fail-on` threshold reached, `2` usage or clone error.

## Classical vs. hybrid: the sample projects

| | [`examples/classical-tls`](examples/classical-tls) | [`examples/hybrid-pqc`](examples/hybrid-pqc) |
| --- | --- | --- |
| TLS versions | TLS 1.0 – 1.2 | TLS 1.3 only |
| Key exchange | ECDHE P-256 / X25519, static RSA, DHE | `X25519MLKEM768` first, X25519 fallback |
| Application crypto | RSA-OAEP key wrapping, ECDH, MD5 | X25519 + ML-KEM-768 combined with HKDF, Go `crypto/mlkem` |
| **Score** | **10 / 100 (F)** | **94 / 100 (A)** |
| Reports | [md](examples/reports/classical-tls.md) · [html](examples/reports/classical-tls.html) · [json](examples/reports/classical-tls.json) | [md](examples/reports/hybrid-pqc.md) · [html](examples/reports/hybrid-pqc.html) · [json](examples/reports/hybrid-pqc.json) |

The hybrid project still uses classical certificates: post-quantum WebPKI certificates are not broadly
deployable yet, and signatures are not exposed to harvest-now-decrypt-later. Fixing key exchange first is
the recommended order.

## How the assessment works

Every finding has a **quantum status** and a **risk**:

| Quantum status | Meaning |
| --- | --- |
| `vulnerable` | Broken by Shor's algorithm (RSA, ECC, DH, DSA) |
| `weakened` | Security margin halved by Grover's algorithm (AES-128) |
| `classically-broken` | Insecure today (TLS 1.0, MD5, RC4, disabled verification) |
| `hybrid` | Classical algorithm paired with a post-quantum one |
| `resistant` | Post-quantum (ML-KEM, ML-DSA, SLH-DSA, XMSS/LMS) |
| `unknown` | Crypto library or key whose exposure depends on usage |

Risk is `critical` (committed private keys), `high` (quantum-vulnerable key exchange/encryption, broken protocols),
`medium` (quantum-vulnerable signatures, weak hashes), `low` or `info`. Key exchange ranks above signatures because
recorded traffic can be decrypted retroactively, while forged signatures need a quantum computer at the time of the attack.

The **readiness score** is `100 × exp(−penalty / 60)`, where each rule contributes its risk weight once plus a
diminishing amount for repeats, so one pattern repeated 500 times does not dominate. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40.

**Test code.** Findings in test directories and fixtures (`tests/`, `testdata/`, `fixtures/`, `__tests__/`, …) and in
test files (`test_*.py`, `*_test.go`, `*.spec.ts`, `*Test.java`, …) are still reported, but their risk is capped at
`low` and they are marked `"in_test": true`. Test certificates and `verify=False` in tests should not fail your build;
use `--full-risk-tests` if they should. Hashes explicitly marked `usedforsecurity=False` are not reported.

**Verification opt-outs.** Disabling certificate verification inside a branch that checks a verification
option (for example an HTTP client mapping `verify=False` to `CERT_NONE`, or `InsecureSkipVerify: true` under
`if opts.Insecure`) is `low`: the code implements an opt-out rather than turning verification off. Unconditional
disabling stays `high`.

**Hybrid awareness.** A classical key-exchange finding on the same line as ML-KEM (e.g. `X25519MLKEM768:X25519`)
becomes `info`/`hybrid`. In a file that also uses an ML-KEM KEM it becomes `low`, with a note to verify that both secrets are combined.

## Use in CI

As a GitHub Action:

```yaml
- uses: actions/checkout@v4
- uses: seyhunak/quantumready@v0.1.2
  with:
    fail-on: high        # none | low | medium | high | critical
```

The action writes `quantumready-report/{inventory.json,report.md,report.html}` and adds the Markdown report to the job summary.
Or call the CLI directly: `pip install git+https://github.com/seyhunak/quantumready && quantumready scan . --fail-on high`.

## Limitations

QuantumReady v0.1 is a static, pattern-based scanner. It does not parse certificates, probe live TLS endpoints or
follow data flow, so expect some false positives (e.g. `md5` used for cache keys) and false negatives (crypto hidden behind
wrappers). Treat findings as leads for review, not as a complete audit. Ignore noise with `.quantumreadyignore`.

## Roadmap

- CycloneDX CBOM export
- Live TLS endpoint probing (negotiated groups, certificate algorithms)
- X.509 certificate and SSH key parsing
- SARIF output for GitHub code scanning
- AST-based detection for Python, Go and Java to cut false positives
- Migration playbooks per framework (Spring, Node.js, Go, nginx, Envoy)

## Contributing

Rules are single regular expressions in [`quantumready/rules.py`](quantumready/rules.py), so adding detection for a new
library or language is usually a few lines and a test. See [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
python -m unittest discover -s tests
```

## Built with Claude

QuantumReady v0.1 was built with [Claude](https://claude.com/claude-code), Anthropic's AI model, using Claude Code.
Claude accelerated development of this first release, from the detection rules and scanner to the reports, tests and
sample projects, so it could reach the open-source community sooner. The project is maintained in the open, and
contributions from everyone are welcome, whether written by hand or with an AI assistant.

## License

[Apache License 2.0](LICENSE)
