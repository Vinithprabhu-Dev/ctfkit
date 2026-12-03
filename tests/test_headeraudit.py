import http.server
import threading
import unittest

from ctfkit import headeraudit

GOOD = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


class AuditTests(unittest.TestCase):
    def test_good_headers_have_no_findings(self):
        self.assertEqual(headeraudit.audit(GOOD), [])

    def test_everything_missing(self):
        findings = headeraudit.audit({})
        self.assertEqual(len([f for f in findings if f[0] == "missing"]), 6)

    def test_header_names_are_case_insensitive(self):
        lowered = {k.lower(): v for k, v in GOOD.items()}
        self.assertEqual(headeraudit.audit(lowered), [])

    def test_frame_ancestors_replaces_x_frame_options(self):
        names = [m for _, m in headeraudit.audit(GOOD)]
        self.assertFalse(any("X-Frame-Options" in m for m in names))

    def test_hsts_skipped_on_http(self):
        headers = dict(GOOD)
        del headers["Strict-Transport-Security"]
        self.assertEqual(headeraudit.audit(headers, is_https=False), [])

    def test_weak_hsts_and_csp(self):
        headers = dict(GOOD, **{
            "Strict-Transport-Security": "max-age=60",
            "Content-Security-Policy": "script-src 'unsafe-inline'; frame-ancestors 'none'",
        })
        messages = [m for level, m in headeraudit.audit(headers) if level == "weak"]
        self.assertEqual(len(messages), 2)

    def test_wrong_nosniff_value(self):
        findings = headeraudit.audit(dict(GOOD, **{"X-Content-Type-Options": "sniff"}))
        self.assertTrue(any(level == "weak" for level, _ in findings))

    def test_server_banner_is_info(self):
        findings = headeraudit.audit(dict(GOOD, Server="nginx/1.18.0"))
        self.assertEqual(findings, [("info", "Server reveals software details: nginx/1.18.0")])

    def test_rejects_non_http_urls(self):
        with self.assertRaises(ValueError):
            headeraudit.fetch_headers("file:///etc/passwd")


class FetchTests(unittest.TestCase):
    def test_fetch_from_local_server(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Server", "testsrv")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        status, headers, _ = headeraudit.fetch_headers("http://127.0.0.1:%d/" % server.server_port)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Server"], "testsrv")


if __name__ == "__main__":
    unittest.main()
