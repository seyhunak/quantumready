"""Detection rules for cryptographic usage.

Each rule is a single-line regular expression. Rules are deliberately simple so
they are easy to review and extend: see CONTRIBUTING.md for how to add one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import FrozenSet, List, Optional, Pattern

RISK_LEVELS = ("info", "low", "medium", "high", "critical")
RISK_ORDER = {name: index for index, name in enumerate(RISK_LEVELS)}

QUANTUM_STATUSES = {
    "vulnerable": "Broken by a cryptographically relevant quantum computer (Shor's algorithm).",
    "weakened": "Security margin reduced by Grover's algorithm; larger parameters recommended.",
    "classically-broken": "Already insecure today, regardless of quantum computers.",
    "hybrid": "Classical algorithm combined with a post-quantum algorithm.",
    "resistant": "Post-quantum or otherwise quantum-resistant.",
    "unknown": "Cryptographic capability whose exposure depends on how it is used.",
}

CATEGORIES = (
    "key-exchange",
    "public-key",
    "signature",
    "protocol",
    "certificate-validation",
    "symmetric",
    "hash",
    "key-material",
    "pqc",
    "library",
)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    algorithm: str
    quantum_status: str
    risk: str
    remediation: str
    pattern: Pattern[str]
    languages: Optional[FrozenSet[str]] = None
    confidence: str = "high"
    key_exchange: bool = False

    def applies_to(self, language: str) -> bool:
        return self.languages is None or language in self.languages

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "algorithm": self.algorithm,
            "quantum_status": self.quantum_status,
            "risk": self.risk,
            "confidence": self.confidence,
            "remediation": self.remediation,
            "languages": sorted(self.languages) if self.languages else ["*"],
            "pattern": self.pattern.pattern,
        }


def _rule(
    rule_id: str,
    title: str,
    category: str,
    algorithm: str,
    status: str,
    risk: str,
    remediation: str,
    regex: str,
    languages: Optional[str] = None,
    confidence: str = "high",
    key_exchange: bool = False,
    ignore_case: bool = False,
) -> Rule:
    return Rule(
        id=rule_id,
        title=title,
        category=category,
        algorithm=algorithm,
        quantum_status=status,
        risk=risk,
        remediation=remediation,
        pattern=re.compile(regex, re.IGNORECASE if ignore_case else 0),
        languages=frozenset(languages.split()) if languages else None,
        confidence=confidence,
        key_exchange=key_exchange,
    )


# A line or file that uses a post-quantum KEM. Classical key exchange next to it
# is most likely one half of a hybrid scheme.
PQC_KEM_RE = re.compile(r"ml[-_]?kem|kyber|frodokem|oqs\.KeyEncapsulation", re.IGNORECASE)

V = "vulnerable"

RULES: List[Rule] = [
    # ------------------------------------------------------------------ RSA
    _rule("QR-RSA-001", "RSA key generation", "public-key", "RSA", V, "high", "rsa",
          r"rsa\.generate_private_key\s*\(|\bRSA\.generate\s*\(|\brsa\.newkeys\s*\(", "python"),
    _rule("QR-RSA-002", "RSA encryption padding (OAEP / PKCS#1 v1.5)", "public-key", "RSA", V, "high", "rsa",
          r"\bPKCS1_OAEP\b|\bPKCS1_v1_5\b|padding\.OAEP\s*\(|padding\.PKCS1v15\s*\(", "python"),
    _rule("QR-RSA-003", "RSA-PSS signature", "signature", "RSA", V, "medium", "rsa-sig",
          r"padding\.PSS\s*\(|\bpss\.new\s*\(", "python"),
    _rule("QR-RSA-010", "RSA key generation or encryption (crypto/rsa)", "public-key", "RSA", V, "high", "rsa",
          r"\brsa\.GenerateKey\s*\(|\brsa\.(?:Encrypt|Decrypt)(?:OAEP|PKCS1v15)\s*\(", "go"),
    _rule("QR-RSA-011", "RSA signature (crypto/rsa)", "signature", "RSA", V, "medium", "rsa-sig",
          r"\brsa\.(?:Sign|Verify)(?:PKCS1v15|PSS)\s*\(", "go"),
    _rule("QR-RSA-020", "RSA via JCA (KeyPairGenerator / Cipher)", "public-key", "RSA", V, "high", "rsa",
          r"getInstance\(\s*\"RSA[\"/]", "java"),
    _rule("QR-RSA-021", "RSA signature algorithm (JCA)", "signature", "RSA", V, "medium", "rsa-sig",
          r"\"[A-Za-z0-9]+with(?:RSA|RSAandMGF1|RSA/PSS)\"", "java"),
    _rule("QR-RSA-030", "RSA key generation (Node.js crypto)", "public-key", "RSA", V, "high", "rsa",
          r"generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa(?:-pss)?['\"]", "javascript"),
    _rule("QR-RSA-031", "RSA encryption (Node.js / node-rsa / forge)", "public-key", "RSA", V, "high", "rsa",
          r"\b(?:public|private)(?:Encrypt|Decrypt)\s*\(|new\s+NodeRSA\s*\(|forge\.pki\.rsa", "javascript"),
    _rule("QR-RSA-032", "RSA-OAEP (WebCrypto / JOSE)", "public-key", "RSA", V, "high", "rsa",
          r"['\"]RSA-OAEP(?:-\d+)?['\"]"),
    _rule("QR-RSA-033", "RSA signature (WebCrypto)", "signature", "RSA", V, "medium", "rsa-sig",
          r"['\"](?:RSASSA-PKCS1-v1_5|RSA-PSS)['\"]"),
    _rule("QR-RSA-040", "RSA (.NET)", "public-key", "RSA", V, "high", "rsa",
          r"\bRSA\.Create\s*\(|\bRSACryptoServiceProvider\b|\bRSACng\b", "csharp"),
    _rule("QR-RSA-041", "RSA (Rust rsa / openssl crates)", "public-key", "RSA", V, "high", "rsa",
          r"\bRsaPrivateKey::new\s*\(|\bRsa::generate\s*\(|\bRsaPublicKey::", "rust"),
    _rule("QR-RSA-042", "RSA (OpenSSL C API)", "public-key", "RSA", V, "high", "rsa",
          r"\bRSA_generate_key(?:_ex)?\s*\(|\bEVP_PKEY_RSA\b|\bRSA_(?:public|private)_(?:encrypt|decrypt)\b", "c"),
    _rule("QR-RSA-043", "RSA (Ruby OpenSSL)", "public-key", "RSA", V, "high", "rsa",
          r"OpenSSL::PKey::RSA\b", "ruby"),
    _rule("QR-RSA-044", "RSA (PHP OpenSSL)", "public-key", "RSA", V, "high", "rsa",
          r"\bOPENSSL_KEYTYPE_RSA\b|\bopenssl_(?:public|private)_(?:encrypt|decrypt)\s*\(", "php"),
    _rule("QR-RSA-050", "RSA key generation (CLI / infrastructure)", "public-key", "RSA", V, "high", "rsa",
          r"\bopenssl\s+(?:genrsa|rsautl)\b|-newkey\s+rsa|\bssh-keygen\b[^\n]*-t\s*rsa\b|"
          r"\balgorithm\s*[=:]\s*[\"']?RSA\b|\bkey_algorithm\s*[=:]\s*[\"']?RSA"),
    _rule("QR-RSA-051", "RSA JWT/JWS algorithm", "signature", "RSA", V, "medium", "rsa-sig",
          r"['\"](?:RS|PS)(?:256|384|512)['\"]"),
    _rule("QR-RSA-052", "RSA SSH key", "signature", "RSA", V, "medium", "rsa-sig",
          r"\bssh-rsa\b|\brsa-sha2-(?:256|512)\b"),
    _rule("QR-RSA-060", "Short asymmetric key length (<= 1024 bits)", "public-key", "RSA", "classically-broken",
          "high", "small-key",
          r"\b(?:key_size|keysize|keySize|modulusLength|bits)\s*[=:]\s*(?:512|768|1024)\b|"
          r"\binitialize\s*\(\s*(?:512|768|1024)\s*\)|\bgenrsa\b[^\n]*\b(?:512|768|1024)\b",
          confidence="medium"),

    # ------------------------------------------------------- Elliptic curve
    _rule("QR-ECC-001", "Elliptic-curve key generation", "public-key", "ECC", V, "high", "ecc",
          r"\bec\.generate_private_key\s*\(|\bECC\.generate\s*\(", "python"),
    _rule("QR-ECC-002", "ECDSA signature", "signature", "ECDSA", V, "medium", "ecc-sig",
          r"\bec\.ECDSA\s*\(|\bSigningKey\.generate\s*\(|^\s*(?:from\s+ecdsa\s+import|import\s+ecdsa\b)", "python"),
    _rule("QR-ECC-003", "ECDH / X25519 key agreement", "key-exchange", "ECDH", V, "high", "ecc-kex",
          r"\bec\.ECDH\s*\(|\bnacl\.public\b", "python", key_exchange=True),
    _rule("QR-ECC-004", "EdDSA signature", "signature", "EdDSA", V, "medium", "ecc-sig",
          r"\bEd25519PrivateKey\b|\bEd448PrivateKey\b|\bnacl\.signing\b", "python"),
    _rule("QR-ECC-010", "ECDSA (crypto/ecdsa)", "signature", "ECDSA", V, "medium", "ecc-sig",
          r"\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(", "go"),
    _rule("QR-ECC-011", "ECDH / X25519 (crypto/ecdh, x/crypto/curve25519)", "key-exchange", "ECDH", V, "high",
          "ecc-kex", r"\becdh\.(?:P256|P384|P521|X25519)\s*\(\s*\)|\bcurve25519\.(?:X25519|ScalarMult)\b",
          "go", key_exchange=True),
    _rule("QR-ECC-012", "NIST curve (crypto/elliptic)", "public-key", "ECC", V, "high", "ecc",
          r"\belliptic\.P(?:224|256|384|521)\s*\(\s*\)", "go"),
    _rule("QR-ECC-013", "Ed25519 (crypto/ed25519)", "signature", "EdDSA", V, "medium", "ecc-sig",
          r"\bed25519\.(?:GenerateKey|Sign|NewKeyFromSeed)\s*\(", "go"),
    _rule("QR-ECC-014", "Classical TLS curve preference", "key-exchange", "ECDH", V, "high", "tls-groups",
          r"\btls\.(?:CurveP256|CurveP384|CurveP521|X25519)\b", "go", key_exchange=True),
    _rule("QR-ECC-020", "Elliptic-curve key pair (JCA)", "public-key", "ECC", V, "high", "ecc",
          r"getInstance\(\s*\"(?:EC|ECDSA)\"|\bECGenParameterSpec\b", "java"),
    _rule("QR-ECC-021", "ECDSA signature algorithm (JCA)", "signature", "ECDSA", V, "medium", "ecc-sig",
          r"\"[A-Za-z0-9]+withECDSA\"", "java"),
    _rule("QR-ECC-022", "Key agreement (JCA)", "key-exchange", "ECDH", V, "high", "ecc-kex",
          r"KeyAgreement\.getInstance\(\s*\"(?:ECDH|X25519|X448|XDH)\"", "java", key_exchange=True),
    _rule("QR-ECC-023", "EdDSA (JCA)", "signature", "EdDSA", V, "medium", "ecc-sig",
          r"getInstance\(\s*\"(?:Ed25519|Ed448|EdDSA)\"", "java"),
    _rule("QR-ECC-030", "Elliptic-curve key pair (Node.js crypto)", "public-key", "ECC", V, "high", "ecc",
          r"generateKeyPair(?:Sync)?\s*\(\s*['\"]ec['\"]|\bec\.genKeyPair\s*\(|require\(\s*['\"]elliptic['\"]\s*\)|"
          r"from\s+['\"]elliptic['\"]", "javascript"),
    _rule("QR-ECC-031", "EdDSA (Node.js / NaCl)", "signature", "EdDSA", V, "medium", "ecc-sig",
          r"generateKeyPair(?:Sync)?\s*\(\s*['\"]ed(?:25519|448)['\"]|\bnacl\.sign\b|@noble/ed25519", "javascript"),
    _rule("QR-ECC-032", "ECDH / X25519 (Node.js / NaCl)", "key-exchange", "ECDH", V, "high", "ecc-kex",
          r"generateKeyPair(?:Sync)?\s*\(\s*['\"]x(?:25519|448)['\"]|\bcreateECDH\s*\(|\bnacl\.box\b", "javascript",
          key_exchange=True),
    _rule("QR-ECC-033", "ECDSA (WebCrypto)", "signature", "ECDSA", V, "medium", "ecc-sig",
          r"\bname\s*:\s*['\"]ECDSA['\"]"),
    _rule("QR-ECC-034", "ECDH (WebCrypto)", "key-exchange", "ECDH", V, "high", "ecc-kex",
          r"\bname\s*:\s*['\"](?:ECDH|X25519)['\"]", key_exchange=True),
    _rule("QR-ECC-040", "ECDSA (.NET)", "signature", "ECDSA", V, "medium", "ecc-sig",
          r"\bECDsa\.Create\s*\(|\bECDsaCng\b", "csharp"),
    _rule("QR-ECC-041", "ECDH (.NET)", "key-exchange", "ECDH", V, "high", "ecc-kex",
          r"\bECDiffieHellman\w*\b", "csharp", key_exchange=True),
    _rule("QR-ECC-042", "Elliptic curve (Rust crates)", "public-key", "ECC", V, "high", "ecc",
          r"\b(?:p256|p384|k256)::|\bed25519_dalek\b|\bx25519_dalek\b", "rust"),
    _rule("QR-ECC-043", "Elliptic curve (OpenSSL C API)", "public-key", "ECC", V, "high", "ecc",
          r"\bEC_KEY_new_by_curve_name\b|\bEVP_PKEY_(?:EC|X25519|ED25519|X448|ED448)\b|\bECDSA_do_sign\b|"
          r"\bECDH_compute_key\b", "c"),
    _rule("QR-ECC-050", "Elliptic-curve key generation (CLI)", "public-key", "ECC", V, "high", "ecc",
          r"\bopenssl\s+ecparam\b|\bgenpkey\s+-algorithm\s+(?:EC|ED25519|ED448|X25519)\b|"
          r"\bssh-keygen\b[^\n]*-t\s*(?:ecdsa|ed25519)\b"),
    _rule("QR-ECC-051", "ECDSA / EdDSA JWT algorithm", "signature", "ECDSA", V, "medium", "ecc-sig",
          r"['\"](?:ES256K?|ES384|ES512|EdDSA)['\"]"),
    _rule("QR-ECC-052", "Elliptic-curve SSH key", "signature", "ECDSA", V, "medium", "ecc-sig",
          r"\becdsa-sha2-nistp\d+\b|\bssh-ed25519\b"),
    _rule("QR-ECC-060", "Named elliptic curve", "public-key", "ECC", V, "high", "ecc",
          r"\b(?:secp256r1|secp384r1|secp521r1|SECP256R1|SECP384R1|SECP521R1|prime256v1|secp256k1|SECP256K1|"
          r"P-256|P-384|P-521|brainpoolP\d+r1)\b", confidence="medium", key_exchange=True),
    _rule("QR-ECC-061", "X25519 / X448 key exchange", "key-exchange", "X25519", V, "high", "ecc-kex",
          r"\b(?:X25519|X448|x25519|x448)\b", confidence="medium", key_exchange=True),

    # ------------------------------------------------- Diffie-Hellman / DSA
    _rule("QR-DH-001", "Finite-field Diffie-Hellman", "key-exchange", "DH", V, "high", "dh",
          r"\bdh\.generate_parameters\s*\(|\bDHParameterNumbers\b", "python", key_exchange=True),
    _rule("QR-DH-002", "Finite-field Diffie-Hellman (Node.js)", "key-exchange", "DH", V, "high", "dh",
          r"\bcreateDiffieHellman(?:Group)?\s*\(|\bgetDiffieHellman\s*\(", "javascript", key_exchange=True),
    _rule("QR-DH-003", "Finite-field Diffie-Hellman (JCA)", "key-exchange", "DH", V, "high", "dh",
          r"getInstance\(\s*\"(?:DH|DiffieHellman)\"", "java", key_exchange=True),
    _rule("QR-DH-004", "Finite-field Diffie-Hellman (OpenSSL C API)", "key-exchange", "DH", V, "high", "dh",
          r"\bDH_new\s*\(|\bDH_generate_key\s*\(|\bEVP_PKEY_DH\b", "c", key_exchange=True),
    _rule("QR-DH-005", "Diffie-Hellman parameters", "key-exchange", "DH", V, "high", "dh",
          r"\bopenssl\s+dhparam\b|\bssl_dhparam\b|-----BEGIN DH PARAMETERS-----", key_exchange=True),
    _rule("QR-DSA-001", "DSA signature", "signature", "DSA", V, "high", "dsa",
          r"\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(|\bdsa\.GenerateKey\s*\(|"
          r"getInstance\(\s*\"(?:DSA|SHA\d*withDSA)\"|\bssh-dss\b|\bssh-keygen\b[^\n]*-t\s*dsa\b"),

    # ------------------------------------------------------- Key material
    _rule("QR-KEY-001", "Classical private key committed to the repository", "key-material", "Private key", V,
          "critical", "key-material", r"-----BEGIN (?:RSA|EC|DSA) PRIVATE KEY-----"),
    _rule("QR-KEY-002", "Private key committed to the repository", "key-material", "Private key", "unknown",
          "critical", "key-material", r"-----BEGIN (?:ENCRYPTED |OPENSSH )?PRIVATE KEY-----"),

    # ----------------------------------------------------------------- TLS
    _rule("QR-TLS-001", "Legacy SSL/TLS version enabled", "protocol", "TLS", "classically-broken", "high",
          "tls-legacy",
          r"(?<![!\-])\b(?:SSLv2|SSLv3|TLSv1(?:\.0|_0)?(?![.\d_])|TLSv1[._]1\b)|\bVersion(?:SSL30|TLS10|TLS11)\b|"
          r"\bPROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b"),
    _rule("QR-TLS-002", "TLS 1.2 allowed (no post-quantum key exchange)", "protocol", "TLS", V, "medium", "tls12",
          r"(?<![!\-])\bTLSv1[._]2\b|\bPROTOCOL_TLSv1_2\b|\bVersionTLS12\b|\bTLS1_2_VERSION\b"),
    _rule("QR-TLS-003", "Static RSA key-exchange cipher suite", "protocol", "RSA", V, "high", "tls-rsa-kex",
          r"\bTLS_RSA_WITH_\w+|(?<![\w-])(?:AES(?:128|256)-(?:GCM-)?SHA(?:256|384)?|DES-CBC3-SHA)(?![\w-])|"
          r"\bkRSA\b"),
    _rule("QR-TLS-004", "(EC)DHE cipher suite (classical key exchange)", "key-exchange", "ECDHE", V, "high",
          "tls-groups", r"\bTLS_(?:EC)?DHE_\w+|\b(?:ECDHE|DHE)-(?:RSA|ECDSA)-[\w-]+", key_exchange=True),
    _rule("QR-TLS-005", "TLS key-exchange groups without a post-quantum hybrid", "key-exchange", "TLS groups", V,
          "high", "tls-groups",
          r"^(?!.*(?:MLKEM|mlkem|Kyber|kyber)).*(?:\bssl_ecdh_curve\b|\becdhCurve\b|"
          r"\b(?:ssl_conf_command|SSLOpenSSLConfCmd)\s+(?:Groups|Curves)\b|^\s*(?:Groups|Curves)\s*=|"
          r"\bCurvePreferences\b|\bnamedGroups\b)"),
    _rule("QR-TLS-010", "Certificate verification disabled", "certificate-validation", "TLS", "classically-broken",
          "high", "cert-verify",
          r"\bverify\s*=\s*False\b|\bInsecureSkipVerify\s*:\s*true\b|\brejectUnauthorized\s*:\s*false\b|"
          r"\bCERT_NONE\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|\bcheck_hostname\s*=\s*False\b|"
          r"\bcurl\s[^\n]*(?:\s-k\b|--insecure\b)|\bVERIFY_NONE\b"),

    # ---------------------------------------------------- Hash / symmetric
    _rule("QR-HASH-001", "MD5", "hash", "MD5", "classically-broken", "medium", "weak-hash",
          r"\bmd5\b", confidence="medium", ignore_case=True),
    _rule("QR-HASH-002", "SHA-1", "hash", "SHA-1", "classically-broken", "medium", "weak-hash",
          r"\bsha-?1\b", confidence="medium", ignore_case=True),
    _rule("QR-SYM-001", "Legacy symmetric cipher (DES / 3DES / RC4 / Blowfish)", "symmetric", "Legacy cipher",
          "classically-broken", "high", "weak-cipher",
          r"\b(?:3des|des-ede3?(?:-cbc)?|desede|tripledes|rc4|arcfour|arc4|rc2|blowfish)\b|\bDES\.new\s*\(|"
          r"[\"']DES/|\bdes-cbc\b", ignore_case=True),
    _rule("QR-SYM-002", "ECB block-cipher mode", "symmetric", "ECB mode", "classically-broken", "medium",
          "weak-cipher", r"\bMODE_ECB\b|\bmodes\.ECB\s*\(|/ECB/|\baes-\d+-ecb\b", ignore_case=True),
    _rule("QR-SYM-003", "AES-128 (reduced margin against Grover)", "symmetric", "AES-128", "weakened", "low",
          "aes128", r"\baes[-_]?128\b", confidence="medium", ignore_case=True),

    # ------------------------------------------------- Post-quantum (good)
    _rule("QR-PQC-001", "Hybrid post-quantum key exchange", "key-exchange", "Hybrid KEM", "hybrid", "info",
          "pqc-hybrid",
          r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768(?:Draft00)?|"
          r"p256_kyber768|x25519_kyber768|p384_mlkem1024|x25519_mlkem768)\b"),
    _rule("QR-PQC-002", "ML-KEM / Kyber (FIPS 203)", "pqc", "ML-KEM", "resistant", "info", "pqc",
          r"\bml[-_]?kem(?:[-_]?\d{3,4})?\b|\bkyber(?:[-_]?\d{3,4})?\b|\bcrystals-kyber\b", ignore_case=True),
    _rule("QR-PQC-003", "ML-DSA / Dilithium (FIPS 204)", "pqc", "ML-DSA", "resistant", "info", "pqc",
          r"\bml[-_]?dsa(?:[-_]?\d{2})?\b|\bdilithium[235]?\b", ignore_case=True),
    _rule("QR-PQC-004", "SLH-DSA / SPHINCS+ (FIPS 205)", "pqc", "SLH-DSA", "resistant", "info", "pqc",
          r"\bslh[-_]?dsa\w*|\bsphincs\+?\w*", ignore_case=True),
    _rule("QR-PQC-005", "FN-DSA / Falcon", "pqc", "FN-DSA", "resistant", "info", "pqc",
          r"\bFN-DSA\b|\bFalcon-?(?:512|1024)\b"),
    _rule("QR-PQC-006", "Stateful hash-based signature (XMSS / LMS)", "pqc", "XMSS/LMS", "resistant", "info", "pqc",
          r"\bXMSS(?:MT)?\b|\bHSS[-_/]LMS\b"),
    _rule("QR-PQC-007", "Open Quantum Safe (liboqs)", "pqc", "liboqs", "resistant", "info", "pqc",
          r"\bliboqs\b|\boqsprovider\b|^\s*import\s+oqs\b|\boqs\.(?:KeyEncapsulation|Signature)\b"),
]


def rules_by_id() -> dict:
    return {rule.id: rule for rule in RULES}
