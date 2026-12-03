import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from quantumready.inventory import build_inventory, compute_score, grade_for
from quantumready.report import render_html, render_markdown
from quantumready.rules import RULES
from quantumready.scanner import ScanOptions, Scanner, is_test_path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def scan_snippet(text: str, language: str):
    return Scanner().scan_text(text, "snippet", language)


def rule_ids(findings):
    return {f.rule_id for f in findings}


class RuleDetectionTests(unittest.TestCase):
    def test_python_rsa(self):
        found = scan_snippet("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)", "python")
        self.assertIn("QR-RSA-001", rule_ids(found))
        self.assertEqual(found[0].quantum_status, "vulnerable")

    def test_go_ecdsa_and_curves(self):
        found = scan_snippet("k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "go")
        self.assertTrue({"QR-ECC-010", "QR-ECC-012"} <= rule_ids(found))

    def test_java_rsa_cipher(self):
        found = scan_snippet('Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");', "java")
        self.assertIn("QR-RSA-020", rule_ids(found))

    def test_node_dh(self):
        found = scan_snippet("const dh = crypto.createDiffieHellman(2048);", "javascript")
        self.assertIn("QR-DH-002", rule_ids(found))

    def test_language_specific_rules_do_not_leak(self):
        found = scan_snippet("rsa.GenerateKey(rand.Reader, 2048)", "python")
        self.assertNotIn("QR-RSA-010", rule_ids(found))

    def test_tls_versions(self):
        legacy = scan_snippet("ssl_protocols TLSv1 TLSv1.1;", "config")
        self.assertIn("QR-TLS-001", rule_ids(legacy))
        modern = scan_snippet("ssl_protocols TLSv1.2 TLSv1.3;", "config")
        self.assertNotIn("QR-TLS-001", rule_ids(modern))
        self.assertIn("QR-TLS-002", rule_ids(modern))

    def test_disabled_protocols_are_not_flagged(self):
        found = scan_snippet("ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1", "python")
        self.assertNotIn("QR-TLS-001", rule_ids(found))
        found = scan_snippet("CipherString = DEFAULT:!SSLv3", "config")
        self.assertNotIn("QR-TLS-001", rule_ids(found))

    def test_static_rsa_suite_vs_ecdhe(self):
        found = scan_snippet("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;", "config")
        self.assertNotIn("QR-TLS-003", rule_ids(found))
        found = scan_snippet("ssl_ciphers AES256-SHA;", "config")
        self.assertIn("QR-TLS-003", rule_ids(found))

    def test_private_key_is_critical(self):
        found = scan_snippet("-----BEGIN RSA PRIVATE KEY-----", "key")
        self.assertEqual(found[0].risk, "critical")

    def test_cert_verification_disabled(self):
        found = scan_snippet("requests.get(url, verify=False)", "python")
        self.assertIn("QR-TLS-010", rule_ids(found))

    def test_pqc_detected(self):
        found = scan_snippet('kem = oqs.KeyEncapsulation("ML-KEM-768")', "python")
        statuses = {f.quantum_status for f in found}
        self.assertIn("resistant", statuses)
        self.assertTrue(all(f.risk == "info" for f in found))


class HybridAwarenessTests(unittest.TestCase):
    def test_hybrid_group_line_downgrades_classical_component(self):
        found = scan_snippet("ssl_ecdh_curve X25519MLKEM768:X25519;", "config")
        self.assertNotIn("QR-TLS-005", rule_ids(found))
        self.assertTrue(all(f.risk == "info" for f in found))
        self.assertIn("hybrid", {f.quantum_status for f in found})

    def test_classical_group_line_is_high(self):
        found = scan_snippet("ssl_ecdh_curve X25519:prime256v1;", "config")
        self.assertIn("QR-TLS-005", rule_ids(found))
        self.assertIn("high", {f.risk for f in found})

    def test_go_hybrid_curve_preferences(self):
        found = scan_snippet("CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},", "go")
        self.assertIn("QR-PQC-001", rule_ids(found))
        self.assertTrue(all(f.risk == "info" for f in found))

    def test_file_level_pqc_lowers_risk(self):
        text = "import oqs\nkem = oqs.KeyEncapsulation('ML-KEM-768')\nshared = ec_key.exchange(ec.ECDH(), peer)\n"
        found = [f for f in scan_snippet(text, "python") if f.rule_id == "QR-ECC-003"]
        self.assertEqual(found[0].risk, "low")
        self.assertIn("hybrid", found[0].note)


class ProjectScanTests(unittest.TestCase):
    def test_examples_classical_vs_hybrid(self):
        classical = build_inventory(Scanner().scan(EXAMPLES / "classical-tls"))
        hybrid = build_inventory(Scanner().scan(EXAMPLES / "hybrid-pqc"))
        self.assertGreater(hybrid["summary"]["score"], classical["summary"]["score"] + 50)
        self.assertFalse(classical["summary"]["post_quantum_detected"])
        self.assertTrue(hybrid["summary"]["post_quantum_detected"])
        self.assertEqual(hybrid["summary"]["by_risk"]["high"], 0)

    def test_manifest_libraries(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "package.json").write_text('{"dependencies": {"node-rsa": "^1.1.1", "@noble/post-quantum": "0.2"}}')
            Path(tmp, "requirements.txt").write_text("pycrypto==2.6.1\nrequests==2.0\n")
            result = Scanner().scan(tmp)
        ids = rule_ids(result.findings)
        self.assertIn("QR-LIB-NPM-NODE-RSA", ids)
        self.assertIn("QR-LIB-NPM-NOBLE-POST-QUANTUM", ids)
        self.assertIn("QR-LIB-PYPI-PYCRYPTO", ids)
        self.assertNotIn("QR-LIB-PYPI-CRYPTOGRAPHY", ids)

    def test_skips_binary_vendor_symlink_and_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "x.js").write_text("crypto.createECDH('prime256v1')")
            (root / "blob.py").write_bytes(b"\0\0rsa.generate_private_key(")
            (root / "legacy").mkdir()
            (root / "legacy" / "old.py").write_text("rsa.generate_private_key(")
            (root / ".quantumreadyignore").write_text("# comment\nlegacy/\n")
            outside = root / "outside.py"
            outside.write_text("rsa.generate_private_key(")
            sub = root / "src"
            sub.mkdir()
            try:
                (sub / "link.py").symlink_to(outside)
            except OSError:
                pass
            result = Scanner(options=ScanOptions(exclude=["outside.py"])).scan(root)
        self.assertEqual(result.findings, [])

    def test_inventory_json_shape(self):
        inventory = build_inventory(Scanner().scan(EXAMPLES / "classical-tls"))
        encoded = json.loads(json.dumps(inventory))
        for key in ("tool", "generated_at", "target", "summary", "assets", "remediations", "findings"):
            self.assertIn(key, encoded)
        finding = encoded["findings"][0]
        for key in ("rule_id", "algorithm", "quantum_status", "risk", "file", "line", "remediation"):
            self.assertIn(key, finding)
        self.assertTrue(all(r["steps"] for r in encoded["remediations"]))

    def test_reports_render_and_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "evil.py").write_text("x = '<script>alert(1)</script>' | rsa.generate_private_key(")
            inventory = build_inventory(Scanner().scan(tmp))
        page = render_html(inventory)
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)
        markdown = render_markdown(inventory)
        self.assertIn("\\|", markdown)


class TestCodeTests(unittest.TestCase):
    def test_is_test_path(self):
        for rel in ("tests/certs/server.key", "src/foo_test.go", "pkg/test_auth.py", "web/app.spec.ts",
                    "src/test/java/FooTest.java", "spec/models/user_spec.rb", "a/testdata/key.pem",
                    "lib/__tests__/x.js", "conftest.py"):
            self.assertTrue(is_test_path(rel), rel)
        for rel in ("src/attestation.py", "latest/server.go", "contest.py", "src/tester.js", "app/main.py"):
            self.assertFalse(is_test_path(rel), rel)

    def _scan_fixture(self, **options):
        with tempfile.TemporaryDirectory() as tmp:
            certs = Path(tmp, "tests", "certs")
            certs.mkdir(parents=True)
            (certs / "server.key").write_text("-----BEGIN RSA PRIVATE KEY-----\n")
            Path(tmp, "app.py").write_text("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
            return Scanner(options=ScanOptions(**options)).scan(tmp)

    def test_test_findings_are_downgraded(self):
        by_file = {f.file: f for f in self._scan_fixture().findings}
        key = by_file["tests/certs/server.key"]
        self.assertEqual(key.risk, "low")
        self.assertTrue(key.in_test)
        self.assertIn("test code", key.note)
        self.assertEqual(by_file["app.py"].risk, "high")
        self.assertFalse(by_file["app.py"].in_test)
        self.assertTrue(key.to_dict()["in_test"])
        self.assertNotIn("in_test", by_file["app.py"].to_dict())

    def test_full_risk_tests_option(self):
        by_file = {f.file: f for f in self._scan_fixture(downgrade_tests=False).findings}
        self.assertEqual(by_file["tests/certs/server.key"].risk, "critical")
        self.assertTrue(by_file["tests/certs/server.key"].in_test)


class NonSecurityHashTests(unittest.TestCase):
    def test_usedforsecurity_false_is_skipped(self):
        found = scan_snippet("h = hashlib.md5(data, usedforsecurity=False).hexdigest()", "python")
        self.assertNotIn("QR-HASH-001", rule_ids(found))
        found = scan_snippet("h = hashlib.sha1(data).hexdigest()", "python")
        self.assertIn("QR-HASH-002", rule_ids(found))


class VerifyOptionGuardTests(unittest.TestCase):
    def risk_of_cert_none(self, code, language="python"):
        found = [f for f in scan_snippet(textwrap.dedent(code), language) if f.rule_id == "QR-TLS-010"]
        self.assertEqual(len(found), 1, found)
        return found[0].risk

    def test_python_if_branch_on_verify(self):
        self.assertEqual(self.risk_of_cert_none("""
            def context(verify):
                cert_reqs = "CERT_REQUIRED"
                if verify is False:
                    cert_reqs = "CERT_NONE"
        """), "low")

    def test_python_else_branch_of_verify_check(self):
        self.assertEqual(self.risk_of_cert_none("""
            def cert_verify(self, conn, url, verify):
                if url.lower().startswith("https") and verify:
                    cert_loc = verify
                    if not cert_loc:
                        cert_loc = DEFAULT
                    conn.cert_reqs = "CERT_REQUIRED"
                else:
                    conn.cert_reqs = "CERT_NONE"
        """), "low")

    def test_go_struct_inside_insecure_flag(self):
        self.assertEqual(self.risk_of_cert_none("""
            func client(opts Options) *tls.Config {
            \tif opts.Insecure {
            \t\treturn &tls.Config{
            \t\t\tInsecureSkipVerify: true,
            \t\t}
            \t}
            \treturn &tls.Config{}
            }
        """, "go"), "low")

    def test_unconditional_disable_stays_high(self):
        self.assertEqual(self.risk_of_cert_none("""
            def make_context():
                ctx = ssl.create_default_context()
                ctx.verify_mode = ssl.CERT_NONE
        """), "high")

    def test_unrelated_condition_stays_high(self):
        self.assertEqual(self.risk_of_cert_none("""
            def fetch(url, debug):
                if debug:
                    return requests.get(url, verify=False)
        """), "high")

    def test_guard_stops_at_function_boundary(self):
        self.assertEqual(self.risk_of_cert_none("""
            if verify_enabled:
                setup()

            def fetch(url):
                return requests.get(url, verify=False)
        """), "high")


class ScoreTests(unittest.TestCase):
    def test_empty_scores_100(self):
        self.assertEqual(compute_score([]), 100)
        self.assertEqual(grade_for(100), "A")

    def test_rule_ids_unique(self):
        ids = [rule.id for rule in RULES]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()
