# Contributing to QuantumReady

Thanks for helping the ecosystem get ready for post-quantum cryptography.

## Development

```bash
git clone https://github.com/seyhunak/quantumready && cd quantumready
python -m unittest discover -s tests      # no dependencies needed
python -m quantumready scan examples/classical-tls
```

## Adding a detection rule

1. Add a `_rule(...)` entry to `quantumready/rules.py`:
   - a unique id (`QR-<FAMILY>-<NNN>`),
   - `category`, `algorithm`, `quantum_status` and `risk` (see the README for meanings),
   - a `remediation` key from `quantumready/remediation.py` (add a new entry there if needed),
   - a single-line regex, and the languages it applies to (omit for all files).
   - set `key_exchange=True` if the classical algorithm can be half of a hybrid exchange.
2. Add a test in `tests/test_scanner.py` with a positive example and, where useful, a near-miss that must **not** match.
3. Run the test suite and `quantumready scan examples/...` to check the sample scores still make sense.

Crypto libraries are detected from dependency manifests in `quantumready/libraries.py`.

## Guidelines

- Prefer precise patterns over broad ones: a noisy rule erodes trust in every other finding.
- Remediation text should be actionable and cite a standard (NIST FIPS, RFC, IETF draft) where possible.
- Keep the runtime dependency-free.
- Commit messages: [Conventional Commits](https://www.conventionalcommits.org/).

AI-assisted contributions are welcome; please review and test what you submit as you would your own code.
