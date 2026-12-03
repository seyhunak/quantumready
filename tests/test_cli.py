import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from quantumready.cli import main
from quantumready.github import GitHubError, parse_github_target

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_text_summary(self):
        code, out, _ = run("scan", str(EXAMPLES / "classical-tls"))
        self.assertEqual(code, 0)
        self.assertIn("Readiness score", out)

    def test_json_to_stdout(self):
        code, out, _ = run("scan", str(EXAMPLES / "hybrid-pqc"), "--json", "-")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["summary"]["post_quantum_detected"])

    def test_writes_all_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, _ = run("scan", str(EXAMPLES / "classical-tls"), "-q",
                             "--json", f"{tmp}/r.json", "--markdown", f"{tmp}/r.md", "--html", f"{tmp}/r.html")
            self.assertEqual(code, 0)
            self.assertTrue(Path(tmp, "r.html").read_text().startswith("<!DOCTYPE html>"))
            self.assertIn("# Quantum Readiness Report", Path(tmp, "r.md").read_text())
            json.loads(Path(tmp, "r.json").read_text())

    def test_fail_on_threshold(self):
        self.assertEqual(run("scan", str(EXAMPLES / "classical-tls"), "-q", "--fail-on", "high")[0], 1)
        self.assertEqual(run("scan", str(EXAMPLES / "hybrid-pqc"), "-q", "--fail-on", "high")[0], 0)

    def test_full_risk_tests_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "tests").mkdir()
            Path(tmp, "tests", "k.pem").write_text("-----BEGIN EC PRIVATE KEY-----")
            self.assertEqual(run("scan", tmp, "-q", "--fail-on", "high")[0], 0)
            self.assertEqual(run("scan", tmp, "-q", "--fail-on", "high", "--full-risk-tests")[0], 1)

    def test_missing_path(self):
        self.assertEqual(run("scan", "/definitely/not/here")[0], 2)

    def test_rules_listing(self):
        code, out, _ = run("rules", "--json")
        self.assertEqual(code, 0)
        self.assertGreater(len(json.loads(out)), 50)


class GitHubTargetTests(unittest.TestCase):
    def test_parse_variants(self):
        t = parse_github_target("https://github.com/seyhunak/quantumready")
        self.assertEqual((t.owner, t.repo, t.ref), ("seyhunak", "quantumready", None))
        t = parse_github_target("github.com/openssl/openssl.git")
        self.assertEqual(t.repo, "openssl")
        t = parse_github_target("https://github.com/golang/go/tree/release-branch.go1.24")
        self.assertEqual(t.ref, "release-branch.go1.24")
        t = parse_github_target("gh:pyca/cryptography@main")
        self.assertEqual((t.owner, t.repo, t.ref), ("pyca", "cryptography", "main"))

    def test_rejects_non_github_and_injection(self):
        self.assertIsNone(parse_github_target("./examples"))
        self.assertIsNone(parse_github_target("https://gitlab.com/a/b"))
        self.assertIsNone(parse_github_target("gh:-oops/repo"))
        self.assertIsNone(parse_github_target("gh:owner/repo@--upload-pack=evil"))
        with self.assertRaises(GitHubError):
            parse_github_target("gh:owner/repo@a/../b")


if __name__ == "__main__":
    unittest.main()
