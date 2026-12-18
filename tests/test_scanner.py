# End-to-end and unit tests. No network access needed: everything runs
# against the mock sites in mock_sites.py on 127.0.0.1.
#
#   python -m unittest discover -s tests -v

import contextlib
import io
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mock_sites
from reporter.common import collect_findings
from scanner.core import run_scan
from utils import wporg, wpscan_db, stealth
from utils.target import normalise, TargetError

wporg.ENABLED = False   # keep tests offline


def scan(url, **options):
    opts = {"mode": "wordpress", "active": True, "active_confirmed": True}
    opts.update(options)
    stealth.STEALTH_MODE = stealth.WAF_EVASION_MODE = False
    with contextlib.redirect_stdout(io.StringIO()):
        results = run_scan(url, opts)
    return results, collect_findings(results)


def titles(findings):
    return [f["title"] for f in findings]


class CleanSiteTests(unittest.TestCase):
    """A site with nothing wrong that answers 200 for every path must not produce vulnerability findings."""

    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = mock_sites.serve(mock_sites.CleanSoft404)
        cls.results, cls.findings = scan(cls.url)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_no_scan_errors(self):
        self.assertEqual(self.results["errors"], [])

    def test_soft_404_recognised(self):
        self.assertTrue(self.results["soft_404"])

    def test_no_false_positives(self):
        allowed = {"Site Not Using HTTPS", "Software Versions Disclosed in Response Headers",
                   "File Upload Functionality Discovered"}
        unexpected = [f"{f['severity']}: {f['title']}" for f in self.findings if f["title"] not in allowed]
        self.assertEqual(unexpected, [])


class VulnerableSiteTests(unittest.TestCase):
    """Every planted issue must be found."""

    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = mock_sites.serve(mock_sites.VulnerableWP)
        cls.results, cls.findings = scan(
            cls.url + "/account/order?id=1001",
            cookie="session=alice", cookie2="session=bob", test_default_creds=True, active_plugin_probe=True,
        )
        cls.titles = titles(cls.findings)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def assertFound(self, fragment, severity=None):
        hits = [f for f in self.findings if fragment in f["title"]]
        self.assertTrue(hits, f"missing finding containing {fragment!r}; got:\n  " + "\n  ".join(self.titles))
        if severity:
            self.assertEqual(hits[0]["severity"], severity, hits[0]["title"])

    def assertNotFound(self, fragment):
        self.assertFalse([t for t in self.titles if fragment in t], f"unexpected finding containing {fragment!r}")

    def test_no_scan_errors(self):
        self.assertEqual(self.results["errors"], [])

    def test_injection(self):
        self.assertFound("Reflected XSS via 'q'", "High")
        self.assertFound("SQL Injection (Error-Based) via 'id'", "Critical")
        self.assertFound("Time-Based Blind SQL Injection via 'id'", "Critical")
        self.assertFound("OS Command Injection via 'host'", "Critical")
        self.assertFound("Open Redirect via 'url'", "Medium")

    def test_escaped_reflection_is_not_xss(self):
        self.assertNotFound("Reflected XSS via 's'")
        xss = [f for f in self.findings if "Reflected XSS" in f["title"]]
        self.assertTrue(all("/search" in f["url"] for f in xss), [f["url"] for f in xss])

    def test_canonical_redirect_is_not_open_redirect(self):
        self.assertNotFound("Open Redirect via 'next'")

    def test_traversal(self):
        self.assertFound("Directory Traversal via 'file'", "High")
        self.assertFound("Directory Traversal via URL Path Segment", "High")

    def test_idor_cross_account(self):
        self.assertFound("IDOR: Second Account Can Read First Account's Object", "High")

    def test_upload(self):
        self.assertFound("Unrestricted File Upload", "Critical")

    def test_exposed_files(self):
        self.assertFound("WordPress Configuration Backup Exposed: /wp-config.php.bak", "Critical")
        self.assertFound("Git Repository Exposed", "High")
        self.assertFound("Backup Archive Exposed: /backup.zip", "High")
        self.assertFound("Directory Listing Enabled: /wp-content/uploads/")
        self.assertFound("WordPress Debug Log Publicly Readable")
        self.assertEqual(len([t for t in self.titles if "Git Repository" in t]), 1, "git exposure reported once")

    def test_secrets_not_copied_into_report(self):
        blob = repr(self.findings)
        self.assertNotIn("hunter2", blob)                 # DB password from the wp-config backup
        self.assertNotIn("bob.tester@example.org", blob)  # e-mail address is masked
        self.assertNotIn("abc123", blob)                  # session cookie value

    def test_wordpress_fingerprint(self):
        self.assertEqual(self.results["recon"]["version"], "6.4.3")
        plugins = self.results["plugins"]
        self.assertEqual(plugins["contact-form-7"]["version"], "5.8.1")
        # ?ver= equal to the core version must not be taken as the plugin version
        self.assertEqual(plugins["core-versioned"]["version"], "2.3.0")
        self.assertIn("woocommerce", plugins)
        self.assertEqual(self.results["themes"]["mock-child"]["version"], "1.0.2")
        self.assertIn("mock-parent", self.results["themes"])

    def test_users_and_auth(self):
        slugs = {u["slug"] for u in self.results["enumeration"]["users"]}
        self.assertEqual(slugs, {"admin", "editor"})
        self.assertFound("Weak / Default Credentials Valid for User 'admin'", "Critical")
        self.assertFound("system.multicall Batches Multiple Auth Attempts")
        self.assertFound("Username Enumeration via Login Error Message")
        self.assertFound("Username Enumeration via Password Reset Form")

    def test_rest_disclosure(self):
        self.assertFound("REST API Returns Non-Public Posts", "High")
        self.assertFound("E-mail Addresses Exposed via REST API (comments)")
        self.assertNotFound("media")   # the public media listing is not a finding

    def test_cors(self):
        self.assertFound("CORS: Arbitrary Origin Reflected With Credentials", "High")


class PassiveModeTests(unittest.TestCase):
    def test_passive_sends_no_payloads(self):
        seen = []

        class Recorder(mock_sites.VulnerableWP):
            def do_GET(self):
                seen.append(("GET", self.path))
                super().do_GET()

            def do_POST(self):
                seen.append(("POST", self.path))
                super().do_POST()

        server, url = mock_sites.serve(Recorder)
        try:
            results, findings = scan(url, active=False)
        finally:
            server.shutdown()

        attack = [p for _, p in seen if any(x in p for x in ("etc/passwd", "SLEEP", "script", "UNION", "evil.example", "LOTR$"))]
        self.assertEqual(attack, [])
        # Read-only XML-RPC capability query is the only POST a passive scan may send.
        self.assertEqual([p for m, p in seen if m == "POST" and p != "/xmlrpc.php"], [])
        self.assertTrue(any(c["status"] == "skipped" for c in results["coverage"]))


class JwtTests(unittest.TestCase):
    def test_alg_none_detected_only_with_differential(self):
        server, url = mock_sites.serve(mock_sites.VulnerableWP)
        try:
            _, findings = scan(url + "/me?x=1", mode="web", cookie=f"auth={mock_sites.SAMPLE_JWT}")
            self.assertIn("JWT alg=none Accepted: Signature Not Verified", titles(findings))
            # Same token against a page that ignores it: nothing to measure, so no claim.
            _, findings = scan(url + "/safe?q=1", mode="web", cookie=f"auth={mock_sites.SAMPLE_JWT}")
            self.assertNotIn("JWT alg=none Accepted: Signature Not Verified", titles(findings))
        finally:
            server.shutdown()


class SingleAccountIdorTests(unittest.TestCase):
    def test_neighbouring_id_is_tentative(self):
        server, url = mock_sites.serve(mock_sites.VulnerableWP)
        try:
            _, findings = scan(url + "/account/order?id=1001", mode="web", cookie="session=alice")
            hits = [f for f in findings if "Potential IDOR via 'id'" in f["title"]]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["confidence"], "Tentative")
            # Without a session the module must not claim anything about object access.
            _, findings = scan(url + "/account/order?id=1001", mode="web")
            self.assertFalse([f for f in findings if "IDOR" in f["title"]])
        finally:
            server.shutdown()


class UnreachableTargetTests(unittest.TestCase):
    def test_unreachable_target_aborts_loudly(self):
        results, findings = scan("http://127.0.0.1:9/")
        self.assertIn("Could not connect", results.get("aborted", ""))

    def test_target_normalisation(self):
        self.assertEqual(normalise("site.com"), ("https://site.com", "https://site.com/"))
        self.assertEqual(normalise("https://site.com/a/b.php?id=1")[0], "https://site.com")
        self.assertEqual(normalise("https://site.com/blog/")[0], "https://site.com/blog")
        with self.assertRaises(TargetError):
            normalise("ftp://site.com")


class WpscanParsingTests(unittest.TestCase):
    DATA = {"demo": {"vulnerabilities": [
        {"title": "Old bug",      "fixed_in": "1.5.0", "references": {"cve": ["2020-1111"]}},
        {"title": "Current bug",  "fixed_in": "3.0.0", "references": {"cve": ["2024-2222"]}, "cvss": {"score": "9.8"}},
        {"title": "Later bug",    "fixed_in": "5.0.0", "introduced_in": "4.0.0", "references": {}},
        {"title": "Unfixed bug",  "fixed_in": None,    "references": {}},
    ]}}

    def test_known_version_filters_fixed_and_not_yet_introduced(self):
        vulns = wpscan_db._parse(self.DATA, "demo", "2.0.0")
        self.assertEqual([v["title"] for v in vulns], ["Current bug", "Unfixed bug"])
        self.assertTrue(all(v["status"] == "verified" for v in vulns))
        self.assertEqual(vulns[0]["cve"], ["CVE-2024-2222"])

    def test_unknown_version_is_marked_unverified(self):
        for unknown in (None, "detected", "trunk"):
            vulns = wpscan_db._parse(self.DATA, "demo", unknown)
            self.assertEqual(len(vulns), 4)
            self.assertTrue(all(v["status"] == "unverified" for v in vulns))

    def test_missing_token_is_reported(self):
        os.environ.pop("WPSCAN_API_TOKEN", None)
        wpscan_db.STATUS["problems"].clear()
        self.assertEqual(wpscan_db.plugin_vulns("demo", "1.0"), [])
        self.assertTrue(any("No WPScan API token" in p for p in wpscan_db.STATUS["problems"]))


class _FakeResp:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def json(self):
        return self._payload


class CveAndPatchLevelTests(unittest.TestCase):
    """WPScan and api.wordpress.org lookups with the network mocked out."""

    def setUp(self):
        self._saved = (wpscan_db.api_get, wporg.api_get, wporg.ENABLED)
        os.environ["WPSCAN_API_TOKEN"] = "test-token"
        wpscan_db._cache.clear(); wpscan_db._halted = False; wpscan_db.STATUS["problems"].clear()
        wporg._plugin_cache.clear(); wporg._core_cache = None; wporg.ENABLED = True

    def tearDown(self):
        wpscan_db.api_get, wporg.api_get, wporg.ENABLED = self._saved
        os.environ.pop("WPSCAN_API_TOKEN", None)
        wpscan_db._halted = False

    def test_cve_findings_and_outdated_plugin(self):
        from scanner import plugins
        wpscan_db.api_get = lambda url, headers=None, timeout=15: _FakeResp(200, {"demo-plugin": {"vulnerabilities": [
            {"title": "Demo Plugin < 3.0 - SQLi", "fixed_in": "3.0.0", "cvss": {"score": "9.8"}, "references": {"cve": ["2024-0001"]}}]}})
        wporg.api_get = lambda url, headers=None, timeout=15: _FakeResp(200, {"version": "3.2.0"})
        html = "<script src='/wp-content/plugins/demo-plugin/a.js?ver=2.1.0'></script>"
        with contextlib.redirect_stdout(io.StringIO()):
            result, findings = plugins.run("http://127.0.0.1:9", html)
        self.assertEqual(result["demo-plugin"]["latest_version"], "3.2.0")
        cve = [f for f in findings if "SQLi" in f["title"]][0]
        self.assertEqual(cve["severity"], "Critical")
        self.assertIn("CVE-2024-0001", cve["evidence"])
        self.assertTrue([f for f in findings if "Out of Date" in f["title"]])

    def test_quota_exhaustion_is_surfaced_not_swallowed(self):
        wpscan_db.api_get = lambda url, headers=None, timeout=15: _FakeResp(429, {})
        self.assertEqual(wpscan_db.plugin_vulns("anything", "1.0"), [])
        self.assertTrue(any("limit reached" in p for p in wpscan_db.STATUS["problems"]))

    def test_core_marked_insecure(self):
        from scanner import recon
        wporg.api_get = lambda url, headers=None, timeout=15: _FakeResp(200, {"6.4.3": "insecure", "6.7.1": "latest"})
        findings = recon.core_patch_findings("6.4.3", "generator meta tag", "high")
        self.assertEqual(findings[0]["severity"], "High")
        self.assertIn("6.7.1", findings[0]["remediation"])


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class TlsTests(unittest.TestCase):
    def test_untrusted_certificate_reported(self):
        tmp = tempfile.mkdtemp()
        key, crt = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                        "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
            def log_message(self, *a): pass

        class QuietServer(HTTPServer):
            def handle_error(self, request, client_address):
                pass   # failed handshakes from the legacy-protocol probes are expected

        server = QuietServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            from scanner import ssl as ssl_mod
            with contextlib.redirect_stdout(io.StringIO()):
                findings = ssl_mod.run(f"https://127.0.0.1:{server.server_address[1]}")
        finally:
            server.shutdown()
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertIn("TLS Certificate Is Not Trusted", titles(findings))
        self.assertFalse([t for t in titles(findings) if "Deprecated TLS" in t])


if __name__ == "__main__":
    unittest.main(verbosity=2)
