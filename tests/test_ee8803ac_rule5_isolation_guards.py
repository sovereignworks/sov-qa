"""Tests for Story ee8803ac Rule #5 isolation guards.

Uses only the stdlib unittest framework and the real guard implementation.
No mocking of the guard is performed; webhook behavior is proven against a
real ephemeral loopback HTTP server.
"""

import http.server
import json
import os
import shlex
import threading
import unittest
from urllib.parse import parse_qsl, urlsplit

from sov_qa.test_isolation_guard import (
    TestIsolationError,
    guard_notifier_send,
    guarded_notify_webhook,
    main,
    require_test_dsn,
    worker_test_dsn,
)

VALID_DSN = "postgresql://u:p@127.0.0.1:5432/sov_test"
LOCALHOST_DSN = "postgresql://u:p@localhost:5432/test_db"
PAYLOAD = {"event": "ee8803ac", "value": 1}
PYTEST_ENV = {"PYTEST_CURRENT_TEST": "tests/test_ee8803ac_rule5_isolation_guards.py::trap"}


class _TrapHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.trap_requests.append((self.command, self.path, body))
        payload = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return None


def _start_trap():
    server = http.server.HTTPServer(("127.0.0.1", 0), _TrapHandler)
    server.trap_requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _stop_trap(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


class TestGuardedNotifyWebhookTrap(unittest.TestCase):
    def test_suppressed_under_pytest_sends_zero_requests(self):
        server, thread = _start_trap()
        try:
            url = "http://127.0.0.1:{0}/hook".format(server.server_address[1])
            result = guarded_notify_webhook(url, PAYLOAD, env=dict(PYTEST_ENV))
            self.assertTrue(result["suppressed"])
            self.assertFalse(result["sent"])
            self.assertEqual(result["reason"], "pytest_active")
            self.assertEqual(len(server.trap_requests), 0)
        finally:
            _stop_trap(server, thread)

    def test_delivers_one_real_post_when_pytest_not_active(self):
        server, thread = _start_trap()
        try:
            url = "http://127.0.0.1:{0}/hook".format(server.server_address[1])
            result = guarded_notify_webhook(url, PAYLOAD, env={})
            self.assertTrue(result["sent"])
            self.assertFalse(result["suppressed"])
            self.assertEqual(result["status"], 200)
            self.assertEqual(len(server.trap_requests), 1)
            method, path, body = server.trap_requests[0]
            self.assertEqual(method, "POST")
            self.assertEqual(path, "/hook")
            self.assertEqual(json.loads(body.decode("utf-8")), PAYLOAD)
        finally:
            _stop_trap(server, thread)

    def test_suppressed_via_real_process_env_without_env_arg(self):
        server, thread = _start_trap()
        previous = os.environ.get("PYTEST_CURRENT_TEST")
        try:
            os.environ["PYTEST_CURRENT_TEST"] = "tests/test_ee8803ac_rule5_isolation_guards.py::trap_real_env"
            url = "http://127.0.0.1:{0}/hook".format(server.server_address[1])
            result = guarded_notify_webhook(url, PAYLOAD)
            self.assertTrue(result["suppressed"])
            self.assertFalse(result["sent"])
            self.assertEqual(len(server.trap_requests), 0)
        finally:
            if previous is None:
                os.environ.pop("PYTEST_CURRENT_TEST", None)
            else:
                os.environ["PYTEST_CURRENT_TEST"] = previous
            _stop_trap(server, thread)


class TestGuardNotifierSend(unittest.TestCase):
    def test_suppressed_noop_under_pytest(self):
        result = guard_notifier_send("https://example.invalid/hook", payload=PAYLOAD, env=dict(PYTEST_ENV))
        self.assertFalse(result["sent"])
        self.assertTrue(result["suppressed"])
        self.assertEqual(result["reason"], "pytest_active")

    def test_raises_under_pytest_when_requested(self):
        with self.assertRaises(TestIsolationError) as caught:
            guard_notifier_send(
                "https://example.invalid/hook",
                payload=PAYLOAD,
                env=dict(PYTEST_ENV),
                raise_on_pytest=True,
            )
        self.assertEqual(caught.exception.code, "outbound_blocked_under_pytest")
        self.assertEqual(str(caught.exception), "outbound_blocked_under_pytest")

    def test_allowed_when_pytest_not_active(self):
        result = guard_notifier_send("https://example.invalid/hook", payload=PAYLOAD, env={})
        self.assertFalse(result["suppressed"])
        self.assertTrue(result["allowed"])


class TestRequireTestDsn(unittest.TestCase):
    def test_accepts_loopback_test_dsns(self):
        self.assertEqual(require_test_dsn(VALID_DSN), VALID_DSN)
        self.assertEqual(require_test_dsn(LOCALHOST_DSN), LOCALHOST_DSN)

    def test_refuses_prod_hosts(self):
        for dsn in (
            "postgresql://u:p@prod.db:5432/sov_test",
            "postgresql://u:p@10.0.0.5:5432/sov_test",
        ):
            with self.subTest(dsn=dsn):
                with self.assertRaises(TestIsolationError) as caught:
                    require_test_dsn(dsn)
                self.assertEqual(caught.exception.code, "prod_dsn_refused")

    def test_refuses_prod_and_reserved_database_names(self):
        for name in ("sov", "sovworks", "publishing", "postgres", "production", "main", "live"):
            dsn = "postgresql://u:p@127.0.0.1:5432/{0}".format(name)
            with self.subTest(name=name):
                with self.assertRaises(TestIsolationError):
                    require_test_dsn(dsn)

    def test_refuses_non_test_database_name(self):
        with self.assertRaises(TestIsolationError):
            require_test_dsn("postgresql://u:p@127.0.0.1:5432/appdb")

    def test_refuses_bad_schemes(self):
        for dsn in (
            "mysql://u:p@127.0.0.1:5432/sov_test",
            "http://[REDACTED]@127.0.0.1:5432/sov_test",
            "sqlite:///sov_test",
            "sov_test",
            "",
        ):
            with self.subTest(dsn=dsn):
                with self.assertRaises(TestIsolationError):
                    require_test_dsn(dsn)

    def test_refuses_loopback_dsns_with_forbidden_query_overrides(self):
        for dsn in (
            VALID_DSN + "?host=prod.db",
            VALID_DSN + "?hostaddr=10.0.0.5",
            VALID_DSN + "?dbname=sov",
            VALID_DSN + "?service=prod",
        ):
            with self.subTest(dsn=dsn):
                with self.assertRaises(TestIsolationError):
                    require_test_dsn(dsn)


class TestWorkerTestDsn(unittest.TestCase):
    def test_distinct_isolated_schemas_per_worker(self):
        dsn_gw0, schema_gw0 = worker_test_dsn(VALID_DSN, "gw0")
        dsn_gw1, schema_gw1 = worker_test_dsn(VALID_DSN, "gw1")
        self.assertEqual(schema_gw0, "sov_test_gw0")
        self.assertEqual(schema_gw1, "sov_test_gw1")
        self.assertNotEqual(schema_gw0, schema_gw1)
        self.assertNotEqual(dsn_gw0, dsn_gw1)
        self.assertIn("sov_test_gw0", dsn_gw0)
        self.assertIn("sov_test_gw1", dsn_gw1)

    def test_rejects_unsafe_worker_id(self):
        with self.assertRaises(TestIsolationError) as caught:
            worker_test_dsn(VALID_DSN, "gw0; DROP TABLE")
        self.assertEqual(caught.exception.code, "invalid_worker_id")

    def test_rejects_prod_dsn_before_isolation(self):
        with self.assertRaises(TestIsolationError):
            worker_test_dsn("postgresql://u:p@prod.db:5432/sov_test", "gw0")

    def test_generated_dsn_options_exact_search_path(self):
        dsn_gw0, schema_gw0 = worker_test_dsn(VALID_DSN, "gw0")
        dsn_gw1, schema_gw1 = worker_test_dsn(VALID_DSN, "gw1")
        self.assertEqual(schema_gw0, "sov_test_gw0")
        self.assertEqual(schema_gw1, "sov_test_gw1")
        params_gw0 = dict(parse_qsl(urlsplit(dsn_gw0).query))
        params_gw1 = dict(parse_qsl(urlsplit(dsn_gw1).query))
        self.assertEqual(params_gw0.get("options"), "-c search_path=sov_test_gw0")
        self.assertEqual(params_gw1.get("options"), "-c search_path=sov_test_gw1")

    def test_generated_dsn_replaces_existing_options_search_path(self):
        input_dsn = VALID_DSN + "?options=-c%20search_path%3Dpublic%20-c%20statement_timeout%3D5000"
        isolated_dsn, schema = worker_test_dsn(input_dsn, "gw0")
        self.assertEqual(schema, "sov_test_gw0")
        pairs = parse_qsl(urlsplit(isolated_dsn).query, keep_blank_values=True)
        self.assertEqual(len([k for k, _ in pairs if k == "options"]), 1)
        options = next(v for k, v in pairs if k == "options")
        tokens = shlex.split(options)
        assignments = []
        index = 0
        while index < len(tokens):
            self.assertEqual(tokens[index], "-c")
            self.assertLess(index + 1, len(tokens))
            key, sep, value = tokens[index + 1].partition("=")
            self.assertEqual(sep, "=")
            assignments.append((key, value))
            index += 2
        search_paths = [value for key, value in assignments if key == "search_path"]
        statement_timeouts = [value for key, value in assignments if key == "statement_timeout"]
        self.assertEqual(search_paths, [schema])
        self.assertEqual(search_paths, ["sov_test_gw0"])
        self.assertEqual(statement_timeouts, ["5000"])
        self.assertEqual(options.count("search_path="), 1)
        self.assertNotIn("search_path=public", options)
        self.assertNotIn("public", options)


class TestCli(unittest.TestCase):
    def test_check_dsn_valid_exits_zero(self):
        self.assertEqual(main(["--check-dsn", VALID_DSN]), 0)

    def test_check_dsn_prod_exits_one(self):
        self.assertEqual(main(["--check-dsn", "postgresql://u:p@prod.db:5432/sov_test"]), 1)


if __name__ == "__main__":
    unittest.main()
