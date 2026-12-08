"""
Unit and integration tests for the IDS/IPS Evasion & Detection Engineering Lab.

Run:
    python -m unittest discover -s tests -v
"""
import json
import os
import sys
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.preprocessors import PreprocessorPipeline
from engine.server import Handler
from engine.signature_engine import (
    EVASION_TECHNIQUES,
    PRESET_PAYLOADS,
    SignatureEngine,
    run_evasion_test,
)


class TestPreprocessorPipeline(unittest.TestCase):
    def setUp(self):
        self.pipe = PreprocessorPipeline()

    def test_stream_reassembly(self):
        norm, actions = self.pipe.process("GET /etc/pa …[FRAGMENT BOUNDARY]… sswd HTTP/1.1", protocol="tcp")
        self.assertIn("/etc/passwd", norm)
        self.assertTrue(any("stream_reassembly" in a for a in actions))

    def test_shell_var_concat_preserves_adjacent_letters(self):
        evaded = "'$u $uU$u'N'$uI$u'O'$u'N'$u $uS$uE$u'L'$uE$uC$uT"
        norm, actions = self.pipe.process(evaded, protocol="http")
        self.assertIn("UNION SELECT", norm)
        self.assertTrue(any("shell_deobfuscator" in a for a in actions))

    def test_base64_pipe_decoding(self):
        norm, actions = self.pipe.process("echo Y2F0IC9ldGMvcGFzc3dk | base64 -d | sh", protocol="tcp")
        self.assertEqual(norm, "cat /etc/passwd")
        self.assertTrue(any("base64" in a for a in actions))

    def test_http_inspect_double_url_and_path_canonicalization(self):
        norm, actions = self.pipe.process("/%252e/%252fetc%252fpasswd", protocol="http")
        self.assertIn("/etc/passwd", norm)
        self.assertTrue(any("percent-decoded" in a for a in actions))

    def test_http_inspect_unicode_homoglyphs(self):
        norm, actions = self.pipe.process("UN\u0456\u03bfN SELEC\u0442", protocol="http")
        self.assertIn("UNioN", norm)
        self.assertTrue(any("homoglyphs" in a for a in actions))

    def test_sql_normalizer_inline_comments_and_scientific(self):
        norm, actions = self.pipe.process("admin' UN/**/ION SE/**/LECT 1e0=1e0--", protocol="http")
        self.assertIn("UNION SELECT 1=1", norm)
        self.assertTrue(any("sql_normalizer" in a for a in actions))


class TestSignatureEngine(unittest.TestCase):
    def test_all_presets_and_evasions_remediated(self):
        for preset in PRESET_PAYLOADS:
            for tech in EVASION_TECHNIQUES:
                if tech == "none":
                    continue
                res = run_evasion_test(preset["payload"], tech, protocol=preset["protocol"])
                self.assertTrue(
                    res["baseline"]["blocked"],
                    f"Baseline missed {preset['label']}",
                )
                self.assertTrue(
                    res["remediated_detection"],
                    f"Remediation missed {preset['label']} with {tech}: norm={res['normalized_payload']!r}",
                )

    def test_benign_query_string_not_falsely_flagged(self):
        eng = SignatureEngine()
        matches = eng.evaluate("GET /index.html?id=1&page=home HTTP/1.1", protocol="http", tuned=True)
        self.assertEqual(matches, [])

    def test_syn_scan_threshold_rule(self):
        eng = SignatureEngine()
        eng.tracker.reset()
        for i in range(4):
            self.assertEqual(eng.evaluate("SYN", protocol="tcp", src_key="scanner-1", syn_flag=True), [])
        matches = eng.evaluate("SYN", protocol="tcp", src_key="scanner-1", syn_flag=True)
        self.assertTrue(any(m["sid"] == 1000009 for m in matches))

    def test_custom_rule_lifecycle_and_export(self):
        eng = SignatureEngine()
        created = eng.add_rule(msg="TEST CUSTOM RULE", content=["evil_token"], protocol="http", severity="high")
        sid = created["sid"]
        try:
            self.assertIn("evil_token", eng.export_snort_rules())
            hits = eng.evaluate("GET /?q=evil_token HTTP/1.1", protocol="http")
            self.assertTrue(any(h["sid"] == sid for h in hits))
        finally:
            self.assertTrue(eng.delete_rule(sid))


class TestServerAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}") as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post(self, path, payload):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_endpoints(self):
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("IDS/IPS Evasion", html)

        status, rules_body = self._get("/api/rules")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(json.loads(rules_body)["count"], 10)

        status, test_res = self._post(
            "/api/test",
            {"payload": "GET /etc/passwd HTTP/1.1", "technique": "http_encoding", "protocol": "tcp"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(test_res["bypassed_detection"])
        self.assertTrue(test_res["remediated_detection"])


if __name__ == "__main__":
    unittest.main()
