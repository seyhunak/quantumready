# Sample projects

Two small projects that implement the same thing, a TLS server plus some application-level key establishment,
in a classical and a hybrid post-quantum way.

| Project | Score | What it shows |
| --- | --- | --- |
| [classical-tls](classical-tls) | 10 / 100 (F) | TLS 1.0–1.2, ECDHE/static RSA/DHE, RSA-OAEP key wrapping, ECDH, MD5 |
| [hybrid-pqc](hybrid-pqc) | 94 / 100 (A) | TLS 1.3 with `X25519MLKEM768`, Go `crypto/mlkem`, X25519 + ML-KEM-768 hybrid KEM in Python |

Generated reports are in [reports/](reports). Regenerate them with:

```bash
for p in classical-tls hybrid-pqc; do
  quantumready scan examples/$p -q --json examples/reports/$p.json \
    --markdown examples/reports/$p.md --html examples/reports/$p.html
done
```

## Requirements for the hybrid configuration

| Component | Hybrid ML-KEM support |
| --- | --- |
| OpenSSL | 3.5+ (`Groups = X25519MLKEM768:...`) |
| nginx | built against OpenSSL 3.5+ (`ssl_ecdh_curve X25519MLKEM768:X25519;`) |
| Go | 1.24+ (`tls.X25519MLKEM768`, enabled by default; `crypto/mlkem`) |
| Python | `liboqs-python` for ML-KEM; `cryptography` for X25519 and HKDF |

The Python demo is runnable with `pip install -r hybrid-pqc/requirements.txt && python hybrid-pqc/hybrid_kem.py`
(liboqs-python needs the liboqs C library; see the [Open Quantum Safe docs](https://openquantumsafe.org/)).
