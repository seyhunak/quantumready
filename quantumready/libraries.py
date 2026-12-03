"""Cryptographic library detection in dependency manifests."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern, Tuple

# ecosystem -> filename globs
MANIFESTS: Dict[str, Tuple[str, ...]] = {
    "pypi": ("requirements*.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg", "environment.yml"),
    "npm": ("package.json",),
    "go": ("go.mod",),
    "maven": ("pom.xml", "build.gradle", "build.gradle.kts"),
    "cargo": ("Cargo.toml",),
    "rubygems": ("Gemfile", "*.gemspec"),
    "nuget": ("*.csproj", "packages.config", "Directory.Packages.props"),
}


@dataclass(frozen=True)
class Library:
    ecosystem: str
    name: str
    description: str
    quantum_status: str
    risk: str
    remediation: str
    pattern: Pattern[str]

    @property
    def rule_id(self) -> str:
        slug = re.sub(r"[^A-Za-z0-9]+", "-", self.name).strip("-").upper()
        return f"QR-LIB-{self.ecosystem.upper()}-{slug}"


def _lib(ecosystem: str, name: str, description: str, status: str = "unknown", risk: str = "low",
         remediation: str = "library-review") -> Library:
    flags = re.IGNORECASE if ecosystem in ("pypi", "nuget") else 0
    pattern = re.compile(r"(?<![\w@./-])" + re.escape(name) + r"(?![\w-])", flags)
    return Library(ecosystem, name, description, status, risk, remediation, pattern)


LIBRARIES: List[Library] = [
    # Python
    _lib("pypi", "cryptography", "pyca/cryptography (RSA, ECC, DH; PQC via OpenSSL 3.5+ roadmap)"),
    _lib("pypi", "pycryptodome", "PyCryptodome (RSA, ECC, DSA)"),
    _lib("pypi", "pycryptodomex", "PyCryptodome (RSA, ECC, DSA)"),
    _lib("pypi", "pycrypto", "PyCrypto (unmaintained since 2013)", "classically-broken", "high", "deprecated-lib"),
    _lib("pypi", "rsa", "python-rsa (pure-Python RSA)", "vulnerable", "medium", "rsa"),
    _lib("pypi", "ecdsa", "python-ecdsa (pure-Python ECDSA)", "vulnerable", "medium", "ecc-sig"),
    _lib("pypi", "pyopenssl", "pyOpenSSL (TLS / X.509)"),
    _lib("pypi", "paramiko", "Paramiko (SSH: RSA, ECDSA, Ed25519)"),
    _lib("pypi", "pynacl", "PyNaCl (X25519, Ed25519)", "vulnerable", "medium", "ecc-kex"),
    _lib("pypi", "pyjwt", "PyJWT (RS*/ES* signatures)"),
    _lib("pypi", "python-jose", "python-jose (JOSE)"),
    _lib("pypi", "jwcrypto", "jwcrypto (JOSE)"),
    _lib("pypi", "liboqs-python", "Open Quantum Safe bindings", "resistant", "info", "pqc"),
    _lib("pypi", "pqcrypto", "PQC primitives", "resistant", "info", "pqc"),
    _lib("pypi", "kyber-py", "Pure-Python ML-KEM", "resistant", "info", "pqc"),
    _lib("pypi", "dilithium-py", "Pure-Python ML-DSA", "resistant", "info", "pqc"),
    # npm
    _lib("npm", "node-forge", "node-forge (RSA, TLS in JS)"),
    _lib("npm", "node-rsa", "node-rsa", "vulnerable", "medium", "rsa"),
    _lib("npm", "elliptic", "elliptic (ECDSA / ECDH)", "vulnerable", "medium", "ecc"),
    _lib("npm", "secp256k1", "secp256k1 (ECDSA)", "vulnerable", "medium", "ecc-sig"),
    _lib("npm", "tweetnacl", "TweetNaCl (X25519, Ed25519)", "vulnerable", "medium", "ecc-kex"),
    _lib("npm", "jsonwebtoken", "jsonwebtoken (RS*/ES* signatures)"),
    _lib("npm", "jose", "jose (JOSE)"),
    _lib("npm", "openpgp", "OpenPGP.js (RSA, ECC)"),
    _lib("npm", "crypto-js", "crypto-js (symmetric; unmaintained)", "unknown", "medium", "deprecated-lib"),
    _lib("npm", "@noble/curves", "noble-curves (ECC)", "vulnerable", "medium", "ecc"),
    _lib("npm", "@noble/post-quantum", "noble-post-quantum (ML-KEM, ML-DSA, SLH-DSA)", "resistant", "info", "pqc"),
    _lib("npm", "mlkem", "ML-KEM", "resistant", "info", "pqc"),
    _lib("npm", "crystals-kyber", "CRYSTALS-Kyber", "resistant", "info", "pqc"),
    # Go
    _lib("go", "golang.org/x/crypto", "Go extended crypto (SSH, curve25519, ...)"),
    _lib("go", "github.com/golang-jwt/jwt", "golang-jwt (RS*/ES* signatures)"),
    _lib("go", "github.com/cloudflare/circl", "CIRCL (includes ML-KEM, ML-DSA, hybrid KEMs)", "resistant", "info",
         "pqc"),
    _lib("go", "github.com/open-quantum-safe/liboqs-go", "Open Quantum Safe Go bindings", "resistant", "info", "pqc"),
    # Java / Kotlin
    _lib("maven", "org.bouncycastle", "Bouncy Castle (classical + PQC providers)"),
    _lib("maven", "io.jsonwebtoken", "JJWT (RS*/ES* signatures)"),
    _lib("maven", "com.nimbusds", "Nimbus JOSE + JWT"),
    _lib("maven", "org.openquantumsafe", "Open Quantum Safe Java bindings", "resistant", "info", "pqc"),
    # Rust
    _lib("cargo", "rsa", "RustCrypto rsa", "vulnerable", "medium", "rsa"),
    _lib("cargo", "ring", "ring (RSA, ECDSA, Ed25519, X25519)"),
    _lib("cargo", "rustls", "rustls (TLS; supports X25519MLKEM768)"),
    _lib("cargo", "openssl", "rust-openssl"),
    _lib("cargo", "p256", "RustCrypto p256", "vulnerable", "medium", "ecc"),
    _lib("cargo", "k256", "RustCrypto k256", "vulnerable", "medium", "ecc"),
    _lib("cargo", "ed25519-dalek", "ed25519-dalek", "vulnerable", "medium", "ecc-sig"),
    _lib("cargo", "x25519-dalek", "x25519-dalek", "vulnerable", "medium", "ecc-kex"),
    _lib("cargo", "ml-kem", "RustCrypto ML-KEM", "resistant", "info", "pqc"),
    _lib("cargo", "ml-dsa", "RustCrypto ML-DSA", "resistant", "info", "pqc"),
    _lib("cargo", "oqs", "Open Quantum Safe Rust bindings", "resistant", "info", "pqc"),
    _lib("cargo", "pqcrypto", "pqcrypto", "resistant", "info", "pqc"),
    # Ruby
    _lib("rubygems", "jwt", "ruby-jwt (RS*/ES* signatures)"),
    _lib("rubygems", "rbnacl", "RbNaCl (X25519, Ed25519)", "vulnerable", "medium", "ecc-kex"),
    _lib("rubygems", "ed25519", "ed25519 gem", "vulnerable", "medium", "ecc-sig"),
    # .NET
    _lib("nuget", "BouncyCastle.Cryptography", "Bouncy Castle .NET (classical + PQC)"),
    _lib("nuget", "System.IdentityModel.Tokens.Jwt", "JWT (RS*/ES* signatures)"),
]


def manifest_ecosystem(filename: str) -> Optional[str]:
    for ecosystem, globs in MANIFESTS.items():
        if any(fnmatch.fnmatchcase(filename, glob) for glob in globs):
            return ecosystem
    return None


def libraries_for(ecosystem: str) -> List[Library]:
    return [lib for lib in LIBRARIES if lib.ecosystem == ecosystem]
