import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import reconkit
from reconkit_core.discovery import deep_page_recon, load_path_wordlist
from reconkit_core.reporters import write_report_file
from reconkit_core.network import build_pinned_opener


def addrinfo(address: str):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sockaddr = (address, 80, 0, 0) if family == socket.AF_INET6 else (address, 80)
    return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]


class ScopeTests(unittest.TestCase):
    def test_private_resolution_is_denied_without_allowlist(self):
        with patch.object(socket, "getaddrinfo", return_value=addrinfo("10.1.2.3")):
            with self.assertRaisesRegex(OSError, "non-public"):
                reconkit.resolve("portal.example")

    def test_exact_private_resolution_allowlist_is_accepted(self):
        with patch.object(socket, "getaddrinfo", return_value=addrinfo("10.1.2.3")):
            self.assertEqual(reconkit.resolve("portal.example", {"10.1.2.3"}), ["10.1.2.3"])

    def test_scope_rejects_allowlist_for_unscoped_domain(self):
        scope = {
            "authorized": True,
            "targets": ["portal.example"],
            "private_ip_allowlist": {"other.example": ["10.1.2.3"]},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scope.json"
            path.write_text(json.dumps(scope), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not in \"targets\""):
                reconkit.load_scope(path)

    def test_default_discovery_wordlist_is_available(self):
        self.assertIn("robots.txt", load_path_wordlist(None))

    def test_deep_recon_handles_invalid_source_map_json(self):
        class Response:
            status = 200
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit):
                return b"not json"

        class Opener:
            def open(self, request, timeout=None):
                return Response()

        with patch("reconkit_core.discovery.build_pinned_opener", return_value=Opener()):
            result = deep_page_recon(
                "portal.example", "https", 443,
                {"scripts": [], "source_maps": ["/app.js.map"], "api_routes": [], "html_comments": []},
                "8.8.8.8", reconkit.RequestBudget(4, 0),
            )
        self.assertEqual(result["source_maps"][0]["source_names"], [])

    def test_report_writer_creates_private_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.md"
            write_report_file(path, "private report")
            self.assertEqual(path.read_text(encoding="utf-8"), "private report")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_output_path_cannot_overwrite_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            scope = Path(directory) / "scope.json"
            scope.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "overwrite the scope"):
                reconkit.validate_report_paths(scope, scope, None)


class FindingTests(unittest.TestCase):
    def test_pinned_opener_disables_environment_proxies(self):
        with patch("urllib.request.getproxies", return_value={"https": "http://proxy.invalid:8888"}):
            opener = build_pinned_opener(
                "portal.example", "https", 443, "8.8.8.8", follow_redirects=True
            )
        self.assertFalse(
            any(isinstance(handler, reconkit.urllib.request.ProxyHandler) for handler in opener.handlers)
        )

    def test_request_budget_fails_closed_at_limit(self):
        budget = reconkit.RequestBudget(2, 0)
        self.assertTrue(budget.consume())
        self.assertTrue(budget.consume())
        self.assertFalse(budget.consume())
        self.assertEqual(budget.used, 2)

    def test_pinned_http_request_works_with_local_fixture(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"local fixture"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        try:
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        except OSError as exc:
            self.skipTest(f"local HTTP fixture unavailable in this environment: {exc}")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, headers, body, error = reconkit.inspect_web(
                "localhost", "http", server.server_port, "127.0.0.1", reconkit.RequestBudget(2, 0)
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertIsNone(error)
        self.assertEqual(status, 200)
        self.assertEqual(body, "local fixture")
        self.assertEqual(headers["content-type"], "text/plain; charset=utf-8")

    def test_https_redirect_does_not_report_plain_http_exposure(self):
        findings = reconkit.check_security_headers(
            {"location": "https://portal.example/"},
            secure_transport=False,
            status=301,
            domain="portal.example",
        )
        self.assertNotIn("HTTP endpoint available", {item["title"] for item in findings})

    def test_redirect_to_other_host_is_not_counted_as_https_upgrade(self):
        findings = reconkit.check_security_headers(
            {"location": "https://other.example/"},
            secure_transport=False,
            status=301,
            domain="portal.example",
        )
        self.assertIn("HTTP endpoint available", {item["title"] for item in findings})

    def test_inferred_technology_is_low_confidence(self):
        findings = reconkit.detect_technologies({}, "<meta name=\"generator\" content=\"WordPress\">")
        php = next(item for item in findings if item.name == "PHP")
        self.assertEqual(php.confidence, "low")
        self.assertEqual(php.evidence_source, "inferred")

    def test_port_scan_visits_every_resolved_address(self):
        class FakeSocket:
            def __init__(self, *args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def settimeout(self, timeout):
                pass

            def connect_ex(self, sockaddr):
                return 0

        with patch.object(reconkit.socket, "socket", FakeSocket):
            result = reconkit.scan_tcp_ports(["203.0.113.4", "2001:4860:4860::8888"], [443])
        self.assertEqual([item["address"] for item in result], ["203.0.113.4", "2001:4860:4860::8888"])
        self.assertEqual([item["open_ports"] for item in result], [[443], [443]])


if __name__ == "__main__":
    unittest.main()
