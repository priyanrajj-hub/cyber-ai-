from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cyber_ai.ai_analyst import (
    _build_redacted_digest,
    _extract_json_object,
    analyze_report,
    chat_about_report,
    clear_ai_cache,
    remediate_finding,
)
from cyber_ai.code_audit import audit_code_directory
from cyber_ai.dep_audit import audit_dependencies_and_ci
from cyber_ai.diff import diff_reports
from cyber_ai.http_client import is_loopback_url, is_public_url, validate_url
from cyber_ai.load_bench import run_loopback_benchmark
from cyber_ai.model_catalog import best_ollama_model, catalog_payload, get_modelfile_template, rank_ollama_models
from cyber_ai.models import AuditReport, Finding
from cyber_ai.oss_tools import detect_oss_tools, run_oss_code_tools
from cyber_ai.perf_audit import audit_static_asset_headers
from cyber_ai.reporter import render_html, write_reports
from cyber_ai.scanner import run_audit
from cyber_ai.server import create_server

FIXTURE_HOME = """<html>
<head>
  <title>Test Fixture Page</title>
  <meta name="description" content="Duplicate demo desc">
  <script src="/app.js"></script>
  <script src="https://cdn.example.invalid/lib.js"></script>
</head>
<body>
  <h1>Main Heading</h1>
  <h3>Skipped Heading</h3>
  <div id="dup"></div><div id="dup"></div>
  <img src="/logo.png">
  <img src="/hero.jpg" alt="image">
  <a href="/about">About</a>
  <a href="/private">Private</a>
  <a href="#does-not-exist">Broken Anchor</a>
  <a href="/missing">Broken Link</a>
  <a href="https://example.org" target="_blank">External</a>
  <form><input type="text" name="email"><button onclick="x()">Send</button></form>
  <p>Lorem ipsum placeholder content</p>
  <script>console.log("debug left behind");</script>
</body>
</html>"""

FIXTURE_ABOUT = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="Duplicate demo desc">
  <title>Test Fixture Page</title>
</head>
<body><main><h1>About</h1></main></body>
</html>"""


class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def do_HEAD(self) -> None:
        if self.path == "/missing":
            self.send_response(404)
            self.end_headers()
            return
        if self.path in ("/app.js", "/logo.png", "/hero.jpg", "/about", "/private", "/"):
            self.send_response(200)
            if self.path == "/hero.jpg":
                self.send_header("Content-Length", str(400 * 1024))
            elif self.path == "/app.js":
                self.send_header("Content-Length", str(60 * 1024))
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /private\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/":
            body = (FIXTURE_HOME + (" " * 1200)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Server", "Apache/2.4.52")
            self.send_header("X-Powered-By", "Express")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Set-Cookie", "sessionid=demo_value")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self' 'unsafe-inline' 'unsafe-eval'",
            )
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/private":
            body = b"<!DOCTYPE html><html><title>Private</title><body><h1>Private</h1></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/about":
            body = FIXTURE_ABOUT.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/app.js":
            body = b"/* ok */"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/logo.png":
            body = b"\x89PNG"
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


class CyberAITestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        cls.port = cls.fixture.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}/"
        cls.thread = threading.Thread(target=cls.fixture.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.fixture.shutdown()
        cls.fixture.server_close()

    def test_url_validation_and_loopback_guard(self) -> None:
        self.assertEqual(validate_url("example.com"), "https://example.com/")
        with self.assertRaises(ValueError):
            validate_url("file:///etc/passwd")
        with self.assertRaises(ValueError):
            validate_url("https://user:pass@example.com/")
        self.assertTrue(is_loopback_url("http://127.0.0.1:8080/")[0])
        self.assertTrue(is_loopback_url("http://localhost:3000/")[0])
        self.assertFalse(is_loopback_url("http://8.8.8.8/")[0])

    def test_full_url_scan_detects_qa_security_and_perf(self) -> None:
        report = run_audit(url=self.base_url, max_pages=5, max_assets=15, use_ai=False)
        rule_ids = {f.id for f in report.findings}
        self.assertEqual(report.pages_scanned, 3)  # /, /about, /missing (/private skipped via robots.txt)
        self.assertIn("QA_HTTP_ERROR", rule_ids)
        self.assertIn("QA_MISSING_CHARSET", rule_ids)
        self.assertIn("QA_MISSING_MAIN_LANDMARK", rule_ids)
        self.assertIn("QA_DUPLICATE_META_DESC", rule_ids)
        self.assertIn("QA_IMG_GENERIC_ALT", rule_ids)
        self.assertIn("QA_BUTTON_MISSING_TYPE", rule_ids)
        self.assertIn("QA_BROKEN_ANCHOR", rule_ids)
        self.assertIn("QA_INLINE_EVENT_HANDLERS", rule_ids)
        self.assertIn("PERF_OVERSIZED_IMAGE", rule_ids)
        self.assertIn("PERF_UNCOMPRESSED_ASSET", rule_ids)
        self.assertIn("PERF_STATIC_NO_CACHE", rule_ids)
        self.assertTrue(any("robots.txt" in n for n in report.notes))
        self.assertIn("QA_MISSING_DOCTYPE", rule_ids)
        self.assertIn("QA_MISSING_LANG", rule_ids)
        self.assertIn("QA_MISSING_VIEWPORT", rule_ids)
        self.assertIn("QA_HEADING_SKIP", rule_ids)
        self.assertIn("QA_DUPLICATE_IDS", rule_ids)
        self.assertIn("QA_DUPLICATE_TITLE", rule_ids)
        self.assertIn("QA_IMG_MISSING_ALT", rule_ids)
        self.assertIn("QA_UNLABELED_INPUT", rule_ids)
        self.assertIn("QA_PLACEHOLDER_TEXT", rule_ids)
        self.assertIn("QA_INLINE_CONSOLE_LOG", rule_ids)
        self.assertIn("QA_BROKEN_LINK", rule_ids)

        self.assertIn("SEC_CORS_WILDCARD_CREDENTIALS", rule_ids)
        self.assertIn("SEC_CSP_UNSAFE_EVAL", rule_ids)
        self.assertIn("SEC_CSP_UNSAFE_INLINE_SCRIPT", rule_ids)
        self.assertIn("SEC_CSP_NO_OBJECT_SRC", rule_ids)
        self.assertIn("SEC_MISSING_NOSNIFF", rule_ids)
        self.assertIn("SEC_MISSING_FRAME_PROTECTION", rule_ids)
        self.assertIn("SEC_COOKIE_FLAGS", rule_ids)
        self.assertIn("SEC_SERVER_VERSION_BANNER", rule_ids)
        self.assertIn("SEC_STACK_DISCLOSURE", rule_ids)
        self.assertIn("SEC_MISSING_SRI", rule_ids)
        self.assertIn("SEC_TARGET_BLANK_NOOPENER", rule_ids)

        self.assertIn("PERF_NO_COMPRESSION", rule_ids)
        self.assertIn("PERF_RENDER_BLOCKING_JS", rule_ids)
        self.assertIn("PERF_NO_CACHE_HEADERS", rule_ids)
        self.assertIn("QA_IMG_MISSING_DIMENSIONS", rule_ids)

        self.assertLess(report.overall_score, 80)
        self.assertEqual(report.ai_summary["provider"], "offline-deterministic")

    def test_code_audit_redacts_secrets_and_flags_sinks(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_secret = "super_secret_demo_token_123456"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("SAMPLE=1\n", encoding="utf-8")
            (root / "app.py").write_text(
                "import subprocess, yaml\n"
                f'AWS = "{fake_aws}"\n'
                f'api_key = "{fake_secret}"\n'  # sentinel-ignore
                'def run(x):\n'
                '    subprocess.run("echo " + x, shell=True)\n'
                '    yaml.load(x)\n'
                '    eval(x)\n'
                'try:\n'
                '    pass\n'
                'except:\n'
                '    pass\n',
                encoding="utf-8",
            )
            (root / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
            (root / "ui.js").write_text("el.innerHTML = userInput;\n", encoding="utf-8")

            findings, count, _notes = audit_code_directory(root)
            ids = {f.id for f in findings}
            self.assertEqual(count, 3)
            self.assertIn("CODE_AWS_KEY", ids)
            self.assertIn("CODE_GENERIC_SECRET_ASSIGN", ids)
            self.assertIn("CODE_PY_SHELL_TRUE", ids)
            self.assertIn("CODE_PY_YAML_LOAD", ids)
            self.assertIn("CODE_PY_EVAL_EXEC", ids)
            self.assertIn("CODE_PY_BARE_EXCEPT_PASS", ids)
            self.assertIn("CODE_PY_SYNTAX_ERROR", ids)
            self.assertIn("CODE_JS_DANGEROUS_HTML", ids)
            self.assertIn("CODE_ENV_NOT_GITIGNORED", ids)

            serialized = json.dumps([f.to_dict() for f in findings])
            self.assertNotIn(fake_aws, serialized)
            self.assertNotIn(fake_secret, serialized)
            self.assertIn("REDACTED", serialized)

    def test_loopback_benchmark_and_non_loopback_refusal(self) -> None:
        bench = run_loopback_benchmark(self.base_url, requests_count=16, concurrency=4)
        self.assertEqual(bench.total_requests, 16)
        self.assertEqual(bench.succeeded, 16)
        self.assertEqual(bench.failed, 0)
        self.assertGreater(bench.rps, 0)
        self.assertLessEqual(bench.min_ms, bench.p50_ms)
        self.assertLessEqual(bench.p50_ms, bench.p95_ms)
        self.assertLessEqual(bench.p95_ms, bench.p99_ms)
        self.assertLessEqual(bench.p99_ms, bench.max_ms)

        with self.assertRaises(ValueError):
            run_loopback_benchmark("https://8.8.8.8/", requests_count=5, concurrency=2)

    def test_reports_write_and_escape_html(self) -> None:
        report = run_audit(url=self.base_url, max_pages=1, max_assets=2, use_ai=False)
        report.findings[0].evidence = "<script>alert(1)</script>"
        html_out = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_reports(report, tmp, stem="test_out")
            for p in paths.values():
                self.assertTrue(p.exists())
                self.assertGreater(p.stat().st_size, 100)

    def test_dashboard_server_security_and_scan_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = create_server(port=0, reports_dir=tmp)
            dash_port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request("GET", "/api/health")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
                self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
                self.assertIsNotNone(resp.getheader("Content-Security-Policy"))
                resp.read()
                conn.close()

                # Reject forged Host header (DNS rebinding guard)
                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.putrequest("GET", "/api/health", skip_host=True)
                conn.putheader("Host", "evil.example")
                conn.endheaders()
                resp = conn.getresponse()
                self.assertEqual(resp.status, 403)
                resp.read()
                conn.close()

                # Reject traversal filename
                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request("GET", "/reports/../secret.txt")
                resp = conn.getresponse()
                self.assertIn(resp.status, (400, 404))
                resp.read()
                conn.close()

                # Run end-to-end scan via API
                payload = json.dumps({"url": self.base_url, "max_pages": 2, "use_ai": False, "run_bench": True, "bench_requests": 8, "bench_concurrency": 2})
                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=20)
                conn.request("POST", "/api/scan", body=payload, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertIn("html_report", data)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request("GET", f"/reports/{data['html_report']}")
                resp = conn.getresponse()
                body = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("Loopback Load Benchmark", body)
                conn.close()

                # Check summaries + /api/diff + DELETE
                prev_groq = os.environ.get("GROQ_API_KEY")
                os.environ["GROQ_API_KEY"] = "test-sentinel-never-leak"
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                    conn.request("GET", "/api/models")
                    resp = conn.getresponse()
                    raw_models = resp.read().decode("utf-8")
                    mdata = json.loads(raw_models)
                    self.assertEqual(resp.status, 200)
                    self.assertGreaterEqual(len(mdata["models"]), 8)
                    self.assertTrue(mdata["providers"]["groq"]["configured"])
                    self.assertNotIn("test-sentinel-never-leak", raw_models)
                    conn.close()
                finally:
                    if prev_groq is None:
                        os.environ.pop("GROQ_API_KEY", None)
                    else:
                        os.environ["GROQ_API_KEY"] = prev_groq

                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request("GET", "/api/reports")
                resp = conn.getresponse()
                rep_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertEqual(len(rep_data["summaries"]), 1)
                conn.close()

                jname = data["json_report"]
                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request(
                    "POST",
                    "/api/diff",
                    body=json.dumps({"baseline": jname, "current": jname}),
                    headers={"Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                diff_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertEqual(diff_data["overall_delta"], 0)
                self.assertEqual(diff_data["added_count"], 0)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request("GET", f"/api/reports/{jname}")
                resp = conn.getresponse()
                rjson = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertIn("findings", rjson)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request("GET", "/api/tools")
                resp = conn.getresponse()
                tdata = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertTrue(any(t["name"] == "bandit" for t in tdata["tools"]))
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request("GET", "/api/modelfile/qwen2.5-coder-sec")
                resp = conn.getresponse()
                mfdata = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertIn("FROM qwen2.5-coder:7b", mfdata["template"])
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request(
                    "POST",
                    "/api/remediate",
                    body=json.dumps({"finding": rjson["findings"][0], "ai_provider": "offline"}),
                    headers={"Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                rem_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertIn("snippet", rem_data)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request(
                    "POST",
                    "/api/chat",
                    body=json.dumps({"report_json": jname, "question": "Top priorities?", "ai_provider": "offline"}),
                    headers={"Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                chat_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertIn("answer", chat_data)
                conn.close()

                stem = jname[:-5]
                conn = http.client.HTTPConnection("127.0.0.1", dash_port, timeout=10)
                conn.request("DELETE", f"/api/reports/{stem}")
                resp = conn.getresponse()
                del_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertEqual(len(del_data["deleted"]), 3)
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_dep_and_ci_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "dependencies": {"left-pad": "latest", "bad": "http://insecure.example/pkg.tgz"},
                        "scripts": {"postinstall": "echo hi"},
                    }
                ),
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text(
                "--extra-index-url http://pypi.insecure.example/simple\nrequests\n",
                encoding="utf-8",
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "permissions: write-all\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@main\n"
                "      - run: echo ${{ github.event.issue.title }}\n",
                encoding="utf-8",
            )
            ids = {f.id for f in audit_dependencies_and_ci(root)}
            self.assertIn("DEP_NPM_UNPINNED", ids)
            self.assertIn("DEP_INSECURE_SOURCE", ids)
            self.assertIn("DEP_NPM_LIFECYCLE_SCRIPT", ids)
            self.assertIn("DEP_NPM_NO_LOCKFILE", ids)
            self.assertIn("DEP_PIP_HTTP_INDEX", ids)
            self.assertIn("DEP_PIP_UNPINNED", ids)
            self.assertIn("CI_WRITE_ALL_PERMS", ids)
            self.assertIn("CI_UNPINNED_ACTION_BRANCH", ids)
            self.assertIn("CI_UNSAFE_EVENT_INTERP", ids)

    def test_diff_and_asset_header_audit(self) -> None:
        base = {
            "target": "http://localhost/",
            "overall_score": 70,
            "scores": {"qa": 60, "security": 80},
            "findings": [
                {"category": "qa", "id": "A", "location": "/", "severity": "medium", "title": "Old"},
                {"category": "qa", "id": "B", "location": "/", "severity": "low", "title": "Same"},
            ],
        }
        curr = {
            "target": "http://localhost/",
            "overall_score": 85,
            "scores": {"qa": 85, "security": 85},
            "findings": [
                {"category": "qa", "id": "B", "location": "/", "severity": "low", "title": "Same"},
                {"category": "security", "id": "C", "location": "/", "severity": "info", "title": "New"},
            ],
        }
        d = diff_reports(base, curr)
        self.assertEqual(d["overall_delta"], 15)
        self.assertEqual(d["added_count"], 1)
        self.assertEqual(d["fixed_count"], 1)
        self.assertEqual(d["unchanged_count"], 1)

        asset_ids = {
            f.id
            for f in audit_static_asset_headers(
                "http://localhost/banner.png",
                "image",
                {"content-length": str(200 * 1024)},
                "http://localhost/",
            )
        }
        self.assertIn("PERF_LEGACY_IMAGE_FORMAT", asset_ids)
        self.assertIn("PERF_STATIC_NO_CACHE", asset_ids)

    def test_unreachable_url_never_scores_100_security_or_perf(self) -> None:
        from cyber_ai.models import TimingMetrics

        rep = AuditReport(target="http://127.0.0.1:1/")
        rep.pages_scanned = 1
        rep.timings.append(
            TimingMetrics(
                url="http://127.0.0.1:1/",
                final_url="http://127.0.0.1:1/",
                status_code=0,
                error="ConnectionRefusedError: refused",
            )
        )
        rep.findings.append(
            Finding(
                id="QA_FETCH_FAILED",
                category="qa",
                severity="high",
                title="Failed to fetch page",
                description="refused",
                location="http://127.0.0.1:1/",
                remediation="Start server",
            )
        )
        rep.finalize()
        self.assertEqual(rep.overall_score, 0)
        self.assertEqual(rep.scores, {"qa": 0})
        self.assertNotIn("security", rep.scores)
        self.assertNotIn("performance", rep.scores)

    def test_ssrf_guard_compact_digest_cache_and_failover(self) -> None:
        # 1. Anti-SSRF public URL check
        self.assertFalse(is_public_url("http://127.0.0.1:8080/")[0])
        self.assertFalse(is_public_url("http://localhost:3000/")[0])
        self.assertFalse(is_public_url("http://169.254.169.254/latest/meta-data/")[0])
        self.assertFalse(is_public_url("http://10.0.0.1/")[0])
        self.assertFalse(is_public_url("http://192.168.1.5/")[0])

        # 2. Compact grouped digest merges duplicate rules
        rep = AuditReport(target="https://example.com/")
        rep.pages_scanned = 1
        for idx in range(5):
            rep.findings.append(
                Finding(
                    id="QA_IMG_MISSING_ALT",
                    category="qa",
                    severity="medium",
                    title="Missing alt",
                    description="d",
                    location=f"https://example.com/p{idx}",
                    remediation="Add alt",
                )
            )
        rep.finalize()
        digest = _build_redacted_digest(rep)
        self.assertEqual(len(digest["rules"]), 1)
        self.assertEqual(digest["rules"][0]["count"], 5)
        self.assertEqual(len(digest["rules"][0]["samples"]), 3)

        # 3. Cache hit + auto failover chain
        clear_ai_cache()
        calls = {"count": 0}

        class _CacheHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_POST(self) -> None:
                calls["count"] += 1
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                b = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": '{"executive_summary":"Cached ok","top_priorities":["Alt text"],"correlations":[],"quick_wins":["Add alt"]}'
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _CacheHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            r1 = analyze_report(
                rep, use_ai=True, provider="openai_compat", model="m1", base_url=f"http://127.0.0.1:{port}/v1"
            )
            r2 = analyze_report(
                rep, use_ai=True, provider="openai_compat", model="m1", base_url=f"http://127.0.0.1:{port}/v1"
            )
            self.assertFalse(r1["cached"])
            self.assertTrue(r2["cached"])
            self.assertEqual(calls["count"], 1)
            self.assertEqual(r1["quick_wins"], ["Add alt"])
        finally:
            srv.shutdown()
            srv.server_close()

        # 4. Hosted Vercel handler guards (no SSRF / no local code_dir / no bench)
        prev_hosted = os.environ.get("SENTINEL_HOSTED")
        import api.index as vercel_api

        srv2 = ThreadingHTTPServer(("127.0.0.1", 0), vercel_api.handler)
        vport = srv2.server_address[1]
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", vport, timeout=10)
            conn.request("GET", "/api/health")
            resp = conn.getresponse()
            hdata = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertTrue(hdata["hosted_guards"])
            conn.close()

            for payload in (
                {"url": "http://127.0.0.1:8080/"},
                {"url": "http://169.254.169.254/latest/meta-data/"},
                {"code_dir": "."},
                {"url": "https://example.com", "run_bench": True},
            ):
                conn = http.client.HTTPConnection("127.0.0.1", vport, timeout=10)
                conn.request(
                    "POST",
                    "/api/scan",
                    body=json.dumps(payload),
                    headers={"Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 400, f"Expected 400 for {payload}")
                conn.close()
        finally:
            srv2.shutdown()
            srv2.server_close()
            if prev_hosted is None:
                os.environ.pop("SENTINEL_HOSTED", None)
            else:
                os.environ["SENTINEL_HOSTED"] = prev_hosted

    def test_ollama_ranking_oss_tools_remediate_and_chat(self) -> None:
        raw_models = [
            "humanizer-12b:latest",
            "hf.co/foo/some-uncensored-model:Q4",
            "llama3.2:3b",
            "qwen3.5:4b",
            "qwen2.5-coder:7b",
        ]
        self.assertEqual(best_ollama_model(raw_models), "qwen2.5-coder:7b")
        with_sec = raw_models + ["foundation-sec-8b-instruct:Q4_K_M"]
        self.assertEqual(rank_ollama_models(with_sec)[0], "foundation-sec-8b-instruct:Q4_K_M")

        tools = detect_oss_tools()
        self.assertTrue(any(t["name"] == "gitleaks" for t in tools))
        self.assertTrue(any(t["name"] == "playwright" for t in tools))

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ok.py"
            p.write_text("x = 1 + 1\n", encoding="utf-8")
            findings, notes = run_oss_code_tools(tmp)
            self.assertIsInstance(findings, list)
            self.assertIsInstance(notes, list)

        rem = remediate_finding(
            {"id": "SEC_MISSING_CSP", "title": "Missing CSP", "remediation": "Add CSP"},
            provider="offline",
        )
        self.assertIn("Content-Security-Policy", rem["snippet"])

        chat = chat_about_report(
            {"target": "https://example.com", "overall_score": 72, "severity_counts": {"medium": 2}},
            "Give me recommended Nginx CSP headers",
            provider="offline",
        )
        self.assertIn("Strict-Transport-Security", chat["answer"])

    def test_sitewide_dedupe_waf_skip_svg_ids_and_header_matrix(self) -> None:
        from cyber_ai.models import PageSnapshot, TimingMetrics
        from cyber_ai.qa_audit import audit_page_qa, parse_html
        from cyber_ai.security_audit import audit_page_security_passive, build_header_matrix

        # 1. Site-wide repeated findings collapse into 1 row with count=10
        rep = AuditReport(target="https://example.com/")
        rep.pages_scanned = 10
        rep.timings.append(TimingMetrics(url="https://example.com/", final_url="https://example.com/", status_code=200))
        for i in range(10):
            rep.findings.append(
                Finding(
                    id="SEC_MISSING_COOP",
                    category="security",
                    severity="low",
                    title="Missing COOP",
                    description="d",
                    location=f"https://example.com/p{i}",
                    remediation="Add COOP",
                )
            )
        rep.finalize()
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].count, 10)
        self.assertIn("10 pages", rep.findings[0].location)
        self.assertGreaterEqual(rep.scores["security"], 98)

        # 2. HTTP 403 WAF page skips passive header/perf warnings
        waf_snap = PageSnapshot(
            url="https://example.com/blocked",
            final_url="https://example.com/blocked",
            status_code=403,
            headers={"content-type": "text/html"},
            raw_headers=[],
            body=b"<html>forbidden</html>",
            text="<html>forbidden</html>",
            timing=TimingMetrics(url="https://example.com/blocked", final_url="https://example.com/blocked", status_code=403),
        )
        parsed_waf = parse_html(waf_snap.text)
        qa_waf = audit_page_qa(waf_snap, parsed_waf, {})
        self.assertEqual([f.id for f in qa_waf], ["QA_WAF_CHALLENGE"])
        self.assertEqual(audit_page_security_passive(waf_snap, parsed_waf), [])

        # 3. Inline SVG duplicate pattern IDs do NOT trigger QA_DUPLICATE_IDS
        svg_html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>SVG</title></head><body><main><h1>OK</h1><svg><defs><pattern id="p1"></pattern></defs></svg><svg><defs><pattern id="p1"></pattern></defs></svg></main></body></html>'
        svg_snap = PageSnapshot(
            url="https://example.com/",
            final_url="https://example.com/",
            status_code=200,
            headers={"content-type": "text/html", "x-content-type-options": "nosniff", "set-cookie": "_ga=123; Secure"},
            raw_headers=[("Set-Cookie", "_ga=123; Secure")],
            body=svg_html.encode("utf-8"),
            text=svg_html,
            timing=TimingMetrics(url="https://example.com/", final_url="https://example.com/", status_code=200),
        )
        parsed_svg = parse_html(svg_html)
        self.assertNotIn("QA_DUPLICATE_IDS", {f.id for f in audit_page_qa(svg_snap, parsed_svg, {})})
        self.assertNotIn("SEC_COOKIE_FLAGS", {f.id for f in audit_page_security_passive(svg_snap, parsed_svg)})
        hm = build_header_matrix(svg_snap)
        self.assertTrue(any(row["header"] == "X-Content-Type-Options" and row["status"] == "pass" for row in hm))

        # 4. Partial CSP (`frame-ancestors 'self';` only) is WEAK, and JSESSIONID on login page is HIGH
        login_html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Login</title></head><body><form><input type="password" name="pw"></form></body></html>'
        login_snap = PageSnapshot(
            url="https://portal.example/cas/login",
            final_url="https://portal.example/cas/login",
            status_code=200,
            headers={"content-type": "text/html", "content-security-policy": "frame-ancestors 'self';"},
            raw_headers=[("Set-Cookie", "JSESSIONID=abc123; Path=/")],
            body=login_html.encode("utf-8"),
            text=login_html,
            timing=TimingMetrics(url="https://portal.example/cas/login", final_url="https://portal.example/cas/login", status_code=200),
        )
        login_sec = audit_page_security_passive(login_snap, parse_html(login_html), is_primary=True)
        by_id = {f.id: f for f in login_sec}
        self.assertIn("SEC_CSP_MISSING_SCRIPT_POLICY", by_id)
        self.assertEqual(by_id["SEC_COOKIE_FLAGS"].severity, "high")
        self.assertEqual(by_id["SEC_MISSING_HSTS"].severity, "high")
        lhm = {row["header"]: row["status"] for row in build_header_matrix(login_snap)}
        self.assertEqual(lhm["Content-Security-Policy"], "weak")

    def test_cache_key_uses_resolved_model_name(self) -> None:
        from cyber_ai.ai_analyst import _resolve_model

        self.assertEqual(
            _resolve_model("openai_compat", "model-a", "http://127.0.0.1:9999/v1"),
            "model-a",
        )
        clear_ai_cache(clear_disk=True)
        # Ensure switching default model under ollama/auto doesn't reuse stale 'auto' cache key
        rep = AuditReport(target="http://127.0.0.1:8888/")
        rep.pages_scanned = 1
        rep.findings.append(
            Finding(
                id="SEC_MISSING_CSP",
                category="security",
                severity="medium",
                title="Missing CSP",
                description="d",
                location="http://127.0.0.1:8888/",
                remediation="Add CSP",
            )
        )
        rep.finalize()
        active_model = {"name": "model-old"}

        class _SwitchHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                b = json.dumps({"models": [{"name": active_model["name"]}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_POST(self) -> None:
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                msg = f'{{"executive_summary":"from {active_model["name"]}","top_priorities":[],"correlations":[],"quick_wins":[]}}'
                b = json.dumps({"message": {"content": msg}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _SwitchHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            r1 = analyze_report(rep, use_ai=True, provider="ollama", base_url=f"http://127.0.0.1:{port}")
            active_model["name"] = "foundation-sec-8b"
            r2 = analyze_report(rep, use_ai=True, provider="ollama", base_url=f"http://127.0.0.1:{port}")
            self.assertEqual(r1["provider"], "ollama:model-old")
            self.assertEqual(r2["provider"], "ollama:foundation-sec-8b")
            self.assertFalse(r2["cached"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_multi_provider_ai_analyst_and_catalog(self) -> None:
        # 1. Reasoning <think> block + markdown fence stripping
        parsed = _extract_json_object(
            '<think>analyzing findings</think>\n```json\n'
            '{"executive_summary":"Hardening ok","top_priorities":["Fix CSP"],"correlations":[],"quick_wins":["Add nosniff"]}\n'
            "```"
        )
        self.assertEqual(parsed["executive_summary"], "Hardening ok")

        # 2. Catalog & Modelfile templates
        cat = catalog_payload(probe_local=False)
        aliases = {m["alias"] for m in cat["models"]}
        self.assertIn("foundation-sec-instruct", aliases)
        self.assertIn("foundation-sec-reasoning", aliases)
        self.assertIn("openrouter-free", aliases)
        self.assertIn("FROM ./Foundation-Sec-8B-Instruct", get_modelfile_template("foundation-sec-instruct"))

        # 3. Mock Ollama + OpenAI-compatible HTTP server
        class _MockAIHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    b = json.dumps({"models": [{"name": "foundation-sec-8b"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path == "/api/chat":
                    inner = (
                        "<think>step 1</think>"
                        '{"executive_summary":"Ollama summary","top_priorities":["Enable HSTS"],"correlations":[],"quick_wins":[]}'
                    )
                    b = json.dumps({"message": {"content": inner}}).encode("utf-8")
                    self.send_response(200)
                elif self.path == "/v1/chat/completions":
                    inner = '{"executive_summary":"Compat summary","top_priorities":["Set CSP"],"correlations":[],"quick_wins":[]}'
                    b = json.dumps({"choices": [{"message": {"content": inner}}]}).encode("utf-8")
                    self.send_response(200)
                elif self.path == "/fail/chat/completions":
                    b = b'{"error":"bad key"}'
                    self.send_response(500)
                else:
                    b = b"{}"
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockAIHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            rep = AuditReport(target="http://127.0.0.1:9999/")
            rep.pages_scanned = 1
            rep.findings.append(
                Finding(
                    id="SEC_MISSING_CSP",
                    category="security",
                    severity="medium",
                    title="Missing CSP",
                    description="desc",
                    location="http://127.0.0.1:9999/",
                    remediation="Add CSP",
                )
            )
            rep.finalize()

            ollama_out = analyze_report(
                rep, use_ai=True, provider="ollama", base_url=f"http://127.0.0.1:{port}"
            )
            self.assertEqual(ollama_out["provider"], "ollama:foundation-sec-8b")
            self.assertEqual(ollama_out["executive_summary"], "Ollama summary")

            compat_out = analyze_report(
                rep,
                use_ai=True,
                provider="openai_compat",
                model="imperum-sec",
                base_url=f"http://127.0.0.1:{port}/v1",
            )
            self.assertEqual(compat_out["provider"], "openai_compat:imperum-sec")
            self.assertEqual(compat_out["executive_summary"], "Compat summary")

            old_key = os.environ.get("OPENAI_COMPAT_API_KEY")
            os.environ["OPENAI_COMPAT_API_KEY"] = "demo-secret-value-xyz"
            try:
                fail_out = analyze_report(
                    rep,
                    use_ai=True,
                    provider="openai_compat",
                    base_url=f"http://127.0.0.1:{port}/fail",
                )
            finally:
                if old_key is None:
                    os.environ.pop("OPENAI_COMPAT_API_KEY", None)
                else:
                    os.environ["OPENAI_COMPAT_API_KEY"] = old_key
            self.assertEqual(fail_out["provider"], "offline-deterministic")
            self.assertIn("OWASP A05:2021 Security Misconfiguration", fail_out["standards_mapped"])
            self.assertNotIn("demo-secret-value-xyz", json.dumps(fail_out))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
