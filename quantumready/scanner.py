"""Walk a project tree and apply detection rules."""

from __future__ import annotations

import fnmatch
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from quantumready.libraries import libraries_for, manifest_ecosystem
from quantumready.rules import PQC_KEM_RE, RISK_ORDER, RULES, Rule

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
    ".venv", "venv", "env", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "site-packages", "dist", "build", "target", ".gradle", ".idea", ".vscode",
    ".next", ".nuxt", "coverage", ".terraform",
}

EXT_LANG: Dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".go": "go",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java", ".gradle": "java",
    ".cs": "csharp",
    ".rs": "rust",
    ".rb": "ruby", ".gemspec": "ruby",
    ".php": "php",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c", ".m": "c", ".mm": "c",
    ".swift": "swift",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "shell",
    ".conf": "config", ".cnf": "config", ".cfg": "config", ".ini": "config", ".yaml": "config",
    ".yml": "config", ".toml": "config", ".json": "config", ".xml": "config", ".properties": "config",
    ".tf": "config", ".hcl": "config", ".env": "config", ".csproj": "config", ".props": "config",
    ".pem": "key", ".key": "key", ".crt": "key", ".cer": "key", ".pub": "key",
    ".md": "docs", ".rst": "docs", ".txt": "docs", ".adoc": "docs",
}

SPECIAL_FILES: Dict[str, str] = {
    "Dockerfile": "shell", "Makefile": "shell", "Jenkinsfile": "java", "Caddyfile": "config",
    "sshd_config": "config", "ssh_config": "config", "Gemfile": "ruby", "Vagrantfile": "ruby",
    "Pipfile": "config", "go.mod": "config", "nginx.conf": "config", "httpd.conf": "config",
}

TEST_DIRS = {
    "test", "tests", "__tests__", "testing", "spec", "specs", "testdata", "test_data", "test-data",
    "fixtures", "__fixtures__", "mocks", "__mocks__", "e2e",
}
TEST_FILE_RE = re.compile(
    r"^(?:test_.+\.py|.+_test\.(?:py|go|rb|exs?)|conftest\.py|.+\.(?:test|spec)\.[cm]?[jt]sx?|"
    r".+(?:Test|Tests|IT)\.(?:java|kt|cs|scala)|.+_spec\.rb)$"
)
TEST_NOTE = "Found in test code or fixtures, so the risk is lowered; confirm it never ships to production."
NON_SECURITY_HASH_RE = re.compile(r"usedforsecurity\s*=\s*False")

# Recognising code that *implements* a "verify" opt-out (e.g. an HTTP client mapping
# verify=False to CERT_NONE) rather than switching verification off unconditionally.
OPTION_GUARDED_RULES = {"QR-TLS-010"}
OPTION_GUARD_NOTE = ("Only applied when a verification option is turned off (the enclosing condition checks it); "
                     "this implements an opt-out rather than disabling verification. Make sure the default "
                     "keeps verification on.")
GUARD_LOOKBACK = 60
_IF_RE = re.compile(r"^\s*(?:if|unless|when)\b|^\s*(?:if)\s*\(")
_ELSE_RE = re.compile(r"^\s*\}?\s*(?:elif|elsif|else\s+if|else)\b")
_BLOCK_START_RE = re.compile(r"^\s*(?:async\s+)?(?:def|class|func|function|fn|public|private|protected|static)\b")
_VERIFY_OPTION_RE = re.compile(
    r"verif|insecure|validate_?cert|check_?cert|cert_?check|ssl_?check|tls_?check|strict_?ssl", re.IGNORECASE
)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _condition_chain_mentions_option(lines: Sequence[str], index: int) -> bool:
    """For an if/elif/else header at ``index``, check every condition of its chain up to the ``if``."""
    indent = _indent(lines[index])
    for j in range(index, max(-1, index - GUARD_LOOKBACK), -1):
        line = lines[j]
        if not line.strip() or _indent(line) > indent:
            continue
        if _indent(line) < indent:
            return False
        if _IF_RE.match(line) and not _ELSE_RE.match(line):
            return bool(_VERIFY_OPTION_RE.search(line))
        if _ELSE_RE.match(line):
            if _VERIFY_OPTION_RE.search(line):
                return True
            continue
        return False
    return False


def guarded_by_verify_option(lines: Sequence[str], index: int) -> bool:
    """True if line ``index`` sits in a block whose condition tests a verification option."""
    current = _indent(lines[index])
    for j in range(index - 1, max(-1, index - GUARD_LOOKBACK), -1):
        line = lines[j]
        if not line.strip():
            continue
        indent = _indent(line)
        if indent >= current:
            continue
        if _IF_RE.match(line) or _ELSE_RE.match(line):
            if _condition_chain_mentions_option(lines, j):
                return True
        elif _BLOCK_START_RE.match(line):
            return False
        if indent == 0:
            return False
        current = indent
    return False

IGNORE_FILE = ".quantumreadyignore"
BINARY_SNIFF = 8192
MAX_LINE = 4000
MAX_SNIPPET = 160


def is_test_path(rel: str) -> bool:
    """True for files inside test / fixture directories or named like test files."""
    parts = rel.split("/")
    if any(part.lower() in TEST_DIRS for part in parts[:-1]):
        return True
    return bool(TEST_FILE_RE.match(parts[-1]))


def detect_language(path: Path) -> Optional[str]:
    name = path.name
    if name in SPECIAL_FILES:
        return SPECIAL_FILES[name]
    if name.startswith("Dockerfile") or name.endswith(".dockerfile"):
        return "shell"
    if name.startswith(".env"):
        return "config"
    if name.startswith("requirements") and name.endswith(".txt"):
        return "config"
    return EXT_LANG.get(path.suffix.lower())


@dataclass
class Finding:
    rule_id: str
    title: str
    category: str
    algorithm: str
    quantum_status: str
    risk: str
    confidence: str
    remediation: str
    file: str
    line: int
    snippet: str
    note: Optional[str] = None
    in_test: bool = False

    def to_dict(self) -> dict:
        data = asdict(self)
        if data["note"] is None:
            del data["note"]
        if not data["in_test"]:
            del data["in_test"]
        return data


@dataclass
class ScanOptions:
    include_docs: bool = False
    exclude: Sequence[str] = ()
    use_ignore_file: bool = True
    downgrade_tests: bool = True
    max_file_size: int = 2_000_000


@dataclass
class ScanResult:
    root: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    languages: Dict[str, int] = field(default_factory=dict)
    duration_ms: int = 0


def _snippet(line: str) -> str:
    text = line.strip()
    if len(text) > MAX_SNIPPET:
        text = text[: MAX_SNIPPET - 1] + "…"
    return text


def _load_ignore(root: Path) -> List[str]:
    path = root / IGNORE_FILE
    if not path.is_file() or path.is_symlink():
        return []
    patterns = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns


def _matches(rel: str, patterns: Iterable[str], is_dir: bool = False) -> bool:
    """Gitignore-like matching: a pattern matches the path, its basename, or a parent directory."""
    name = rel.rsplit("/", 1)[-1]
    for raw in patterns:
        pattern = raw.strip("/")
        if not pattern:
            continue
        if raw.endswith("/") and not is_dir and "/" not in rel:
            continue
        if fnmatch.fnmatchcase(rel, pattern) or fnmatch.fnmatchcase(name, pattern):
            return True
        if rel.startswith(pattern + "/"):
            return True
    return False


class Scanner:
    def __init__(self, rules: Optional[Sequence[Rule]] = None, options: Optional[ScanOptions] = None) -> None:
        self.rules = list(rules if rules is not None else RULES)
        self.options = options or ScanOptions()

    # -------------------------------------------------------------- walking
    def iter_files(self, root: Path, patterns: Sequence[str]) -> Iterator[Tuple[Path, str]]:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            base = Path(dirpath)
            rel_dir = base.relative_to(root).as_posix()
            kept = []
            for d in sorted(dirnames):
                rel = d if rel_dir == "." else f"{rel_dir}/{d}"
                if d in SKIP_DIRS or (base / d).is_symlink() or _matches(rel, patterns, is_dir=True):
                    continue
                kept.append(d)
            dirnames[:] = kept
            for name in sorted(filenames):
                rel = name if rel_dir == "." else f"{rel_dir}/{name}"
                if _matches(rel, patterns):
                    continue
                yield base / name, rel

    # ------------------------------------------------------------- scanning
    def scan(self, root: os.PathLike) -> ScanResult:
        root_path = Path(root).resolve()
        result = ScanResult(root=str(root_path))
        started = time.monotonic()
        patterns = list(self.options.exclude)
        if self.options.use_ignore_file:
            patterns.extend(_load_ignore(root_path))

        if root_path.is_file():
            files: Iterable[Tuple[Path, str]] = [(root_path, root_path.name)]
        else:
            files = self.iter_files(root_path, patterns)

        for path, rel in files:
            language = detect_language(path)
            ecosystem = manifest_ecosystem(path.name)
            if language is None and ecosystem is None:
                continue
            if language == "docs" and not self.options.include_docs and ecosystem is None:
                continue
            text = self._read(path, result)
            if text is None:
                continue
            result.files_scanned += 1
            found: List[Finding] = []
            if language:
                result.languages[language] = result.languages.get(language, 0) + 1
                if language != "docs" or self.options.include_docs:
                    found.extend(self.scan_text(text, rel, language))
            if ecosystem:
                found.extend(self.scan_manifest(text, rel, ecosystem))
            if found and is_test_path(rel):
                for finding in found:
                    finding.in_test = True
                    if self.options.downgrade_tests and RISK_ORDER[finding.risk] > RISK_ORDER["low"]:
                        finding.risk = "low"
                        finding.note = f"{finding.note} {TEST_NOTE}" if finding.note else TEST_NOTE
            result.findings.extend(found)

        result.findings.sort(key=lambda f: (-RISK_ORDER[f.risk], f.file, f.line, f.rule_id))
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _read(self, path: Path, result: ScanResult) -> Optional[str]:
        try:
            if path.is_symlink() or not path.is_file():
                result.files_skipped += 1
                return None
            if path.stat().st_size > self.options.max_file_size:
                result.files_skipped += 1
                return None
            data = path.read_bytes()
        except OSError as exc:
            result.errors.append(f"{path}: {exc}")
            return None
        if b"\0" in data[:BINARY_SNIFF]:
            result.files_skipped += 1
            return None
        return data.decode("utf-8", errors="replace")

    def scan_text(self, text: str, rel: str, language: str) -> List[Finding]:
        rules = [rule for rule in self.rules if rule.applies_to(language)]
        if not rules:
            return []
        file_has_pqc_kem = bool(PQC_KEM_RE.search(text))
        best: Dict[Tuple[int, str, str], Finding] = {}
        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            if len(line) > MAX_LINE:
                line = line[:MAX_LINE]
            line_has_pqc: Optional[bool] = None
            for rule in rules:
                if not rule.pattern.search(line):
                    continue
                if rule.category == "hash" and NON_SECURITY_HASH_RE.search(line):
                    continue  # explicitly marked as a non-security use
                risk, status, note = rule.risk, rule.quantum_status, None
                if rule.key_exchange and status == "vulnerable":
                    if line_has_pqc is None:
                        line_has_pqc = bool(PQC_KEM_RE.search(line))
                    if line_has_pqc:
                        risk, status = "info", "hybrid"
                        note = "Classical component of a hybrid post-quantum key exchange on the same line."
                    elif file_has_pqc_kem:
                        risk = "low"
                        note = ("This file also uses a post-quantum KEM, so this may be the classical half of a "
                                "hybrid scheme. Verify both secrets are combined.")
                finding = Finding(
                    rule_id=rule.id, title=rule.title, category=rule.category, algorithm=rule.algorithm,
                    quantum_status=status, risk=risk, confidence=rule.confidence,
                    remediation=rule.remediation, file=rel, line=lineno, snippet=_snippet(line), note=note,
                )
                if rule.id in OPTION_GUARDED_RULES and guarded_by_verify_option(lines, lineno - 1):
                    finding.risk, finding.note = "low", OPTION_GUARD_NOTE
                key = (lineno, rule.algorithm, rule.category)
                previous = best.get(key)
                if previous is None or RISK_ORDER[finding.risk] > RISK_ORDER[previous.risk]:
                    best[key] = finding
        return sorted(best.values(), key=lambda f: (f.line, f.rule_id))

    def scan_manifest(self, text: str, rel: str, ecosystem: str) -> List[Finding]:
        findings: List[Finding] = []
        libraries = libraries_for(ecosystem)
        seen = set()
        for lineno, line in enumerate(text.splitlines(), 1):
            for lib in libraries:
                if lib.name in seen or not lib.pattern.search(line):
                    continue
                seen.add(lib.name)
                findings.append(Finding(
                    rule_id=lib.rule_id, title=f"Cryptographic dependency: {lib.name}", category="library",
                    algorithm=lib.description, quantum_status=lib.quantum_status, risk=lib.risk,
                    confidence="medium", remediation=lib.remediation, file=rel, line=lineno,
                    snippet=_snippet(line),
                ))
        return findings
