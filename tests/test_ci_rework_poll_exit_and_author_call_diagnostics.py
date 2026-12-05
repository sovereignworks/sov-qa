import json
import math
import re
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sov_qa import author_job, safety_poll

SHA1 = "1234567890abcdef1234567890abcdef12345678"
NEW_CALL_ID = "c" * 32

ALLOWED_KEYS = {
    "prompt",
    "select",
    "input_tiers",
    "exclude_family",
    "idempotency_key",
    "wait_s",
    "timeout_s",
    "deadline_s",
    "resume_session_id",
    "effort",
    "writable_workspace",
    "target_repo",
    "target_branch",
    "story_id",
}

ALLOWED_SELECT_KEYS = {
    "client",
    "service",
    "model",
    "family",
    "is_local",
    "review_tier",
    "capability",
}


def _validate_v1_calls_payload(body):
    if not isinstance(body, dict):
        return (400, "invalid_request")
    if set(body) - ALLOWED_KEYS:
        return (400, "invalid_request")
    if not isinstance(body.get("prompt"), str):
        return (400, "invalid_request")
    if "input_tiers" in body:
        tiers = body["input_tiers"]
        if not isinstance(tiers, list):
            return (400, "invalid_request")
        for tier in tiers:
            if not isinstance(tier, str) or tier not in {
                "external_ok",
                "external_redacted",
                "local_only",
            }:
                return (400, "invalid_request")
    if "wait_s" in body:
        v = body["wait_s"]
        if (
            isinstance(v, bool)
            or type(v) not in (int, float)
            or not math.isfinite(v)
            or not (0 <= v <= 60.0)
        ):
            return (400, "invalid_request")
    if "timeout_s" in body and "deadline_s" in body:
        return (400, "invalid_request")
    for _key in ("timeout_s", "deadline_s"):
        if _key in body:
            v = body[_key]
            if (
                isinstance(v, bool)
                or type(v) not in (int, float)
                or not math.isfinite(v)
                or not (1.0 <= v <= 14400.0)
            ):
                return (400, "invalid_request")
    for _key in ("idempotency_key", "exclude_family", "resume_session_id", "effort"):
        if _key in body and body[_key] is not None:
            if not isinstance(body[_key], str):
                return (400, "invalid_request")
    for _key in ("target_repo", "target_branch", "story_id"):
        v = body.get(_key)
        if not isinstance(v, str) or not v:
            return (400, "invalid_request")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
            return (400, "invalid_request")
    if "select" in body:
        sel = body["select"]
        if not isinstance(sel, dict):
            return (400, "invalid_request")
        if set(sel) - ALLOWED_SELECT_KEYS:
            return (400, "invalid_request")
        for k, v in sel.items():
            if k == "is_local":
                if type(v) is not bool:
                    return (400, "invalid_request")
            else:
                if not isinstance(v, str):
                    return (400, "invalid_request")
            if k == "review_tier" and v not in {"top", "standard", "smoke_only"}:
                return (400, "invalid_request")
    prompt = body.get("prompt") or ""
    if body.get("input_tiers") == ["external_ok"] and re.search(
        r"\b(?:Basic|Bearer)\s+[A-Za-z0-9._~+/-]{8,}", prompt, re.I
    ):
        return (403, "forbidden")
    return (202, "ok")


class _LocalOpener:
    def __init__(self, base_url):
        self._base_url = base_url

    def open(self, request, timeout=None):
        url = request.full_url if isinstance(request, urllib.request.Request) else str(request)
        parsed = urllib.parse.urlparse(url)
        local = urllib.parse.urlparse(self._base_url)
        rewritten = urllib.parse.urlunparse(
            (local.scheme, local.netloc, parsed.path, "", parsed.query, "")
        )
        if isinstance(request, urllib.request.Request):
            headers = {
                key: value
                for key, value in request.header_items()
                if key.lower() not in {"host", "content-length"}
            }
            new_request = urllib.request.Request(
                rewritten,
                data=request.data,
                headers=headers,
                method=request.get_method(),
            )
        else:
            new_request = rewritten
        if timeout is None:
            return urllib.request.urlopen(new_request)
        return urllib.request.urlopen(new_request, timeout=timeout)

    def __call__(self, request, timeout=None):
        return self.open(request, timeout=timeout)


def _send_json(handler, status, payload):
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class _PollHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        pr = {
            "number": 49,
            "state": "open",
            "title": "CI rework poll fixture",
            "labels": [{"name": "sovworks-auto"}],
            "head": {"sha": SHA1, "ref": "sovworks/85d0e8c8"},
            "base": {"sha": "0" * 40, "ref": "main"},
            "updated_at": "2023-11-14T22:13:25Z",
        }
        if path.endswith("/pulls"):
            _send_json(self, 200, [pr])
        elif path.endswith("/pulls/49"):
            _send_json(self, 200, pr)
        elif "check-runs" in path:
            _send_json(self, 200, {"total_count": 0, "check_runs": []})
        elif path.endswith("/reviews"):
            _send_json(self, 200, [])
        elif path.endswith("/comments"):
            _send_json(self, 200, [])
        else:
            _send_json(self, 200, [])

    def log_message(self, format, *args):
        return


class _ForbiddenHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if parsed.path == "/v1/calls":
            _send_json(
                self,
                403,
                {
                    "ok": False,
                    "error": "forbidden",
                    "detail": "BROKER_MARKER_SENSITIVE_PROMPT_403",
                    "echo": "secret-tok-xyz123",
                },
            )
        else:
            _send_json(self, 404, {"ok": False, "error": "not_found"})

    def log_message(self, format, *args):
        return


class _BrokerSchemaHandler(BaseHTTPRequestHandler):
    captured_payloads = []

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        if parsed.path != "/v1/calls":
            _send_json(self, 404, {"ok": False, "error": "not_found"})
            return
        payload = json.loads(raw.decode("utf-8"))
        status, error = _validate_v1_calls_payload(payload)
        if status != 202:
            _send_json(self, status, {"ok": False, "error": error})
            return
        type(self).captured_payloads.append(payload)
        _send_json(
            self, 202, {"id": NEW_CALL_ID, "state": "running", "family": "openai"}
        )

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == f"/v1/calls/{NEW_CALL_ID}/attestation":
            _send_json(
                self,
                200,
                {
                    "ok": True,
                    "id": NEW_CALL_ID,
                    "state": "done",
                    "family": "openai",
                    "caller": "sovworks-author",
                    "target_repo": "sovereignworks/sov-agent",
                    "target_branch": "sovworks/85d0e8c8",
                    "story_id": "85d0e8c8f33b4dadba687b28ec70aa6b",
                    "finished_at": 1700000000.0,
                },
            )
        elif parsed.path == f"/v1/calls/{NEW_CALL_ID}":
            _send_json(
                self,
                200,
                {
                    "id": NEW_CALL_ID,
                    "state": "done",
                    "family": "openai",
                    "answer": json.dumps(
                        {"files": {"docs/capacity_spec.md": "updated\n"}}
                    ),
                },
            )
        else:
            _send_json(self, 404, {"ok": False, "error": "not_found"})

    def log_message(self, format, *args):
        return


def _start_server(handler_class):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


def _stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


class TestCiReworkPollExitAndAuthorCallDiagnostics(unittest.TestCase):
    def test_safety_poll_ci_rework_and_pending_exit_zero_with_own_codes(self):
        server, thread, url = _start_server(_PollHandler)
        try:
            opener = _LocalOpener(url)
            with tempfile.TemporaryDirectory() as tmp:
                counter = [0]

                def run_poll(dispatch_result):
                    counter[0] += 1
                    state_path = Path(tmp) / f"poll-state-{counter[0]}.json"

                    def review_dispatch_fn(candidate, *, read_token):
                        return json.loads(json.dumps(dispatch_result))

                    return safety_poll.run_safety_poll_sweep(
                        "sovereignworks",
                        ["sov-agent"],
                        state_path=state_path,
                        review_dispatch_fn=review_dispatch_fn,
                        github_token="test-token",
                        opener=opener,
                        grace_s=0.0,
                    )

                summary = run_poll(
                    {
                        "ok": False,
                        "verdict": "REWORK",
                        "error_code": "ci_not_green",
                        "error": "ci_not_green",
                        "step": "ci_check",
                        "reviewer_family": "ci",
                        "reviewer_call_id": "ci_not_green",
                        "check_runs": [
                            {
                                "id": 145500470591,
                                "name": "review/cross-family",
                                "conclusion": "failure",
                            }
                        ],
                        "check_run": {"id": 145500470591},
                    }
                )
                self.assertIs(summary["ok"], True)
                self.assertIs(summary["dispatched"][0]["ok"], True)
                self.assertEqual(summary["dispatched"][0]["code"], "ci_not_green")
                self.assertEqual(
                    summary["dispatched"][0]["error_code"], "ci_not_green"
                )
                self.assertEqual(summary["dispatched"][0]["verdict"], "REWORK")
                self.assertEqual(summary["dispatched"][0]["step"], "ci_check")
                self.assertIs(summary["dispatched"][0]["redispatch_requested"], False)
                self.assertNotIn("review_dispatch_failed", json.dumps(summary))

                summary = run_poll(
                    {
                        "ok": True,
                        "action": "wait",
                        "reason": "ci_pending",
                        "verdict": "PENDING",
                        "reviewer_family": "ci",
                        "reviewer_call_id": "ci_pending",
                        "check_runs": [],
                        "check_run": None,
                    }
                )
                self.assertIs(summary["ok"], True)
                self.assertIs(summary["dispatched"][0]["ok"], True)
                self.assertEqual(summary["dispatched"][0]["code"], "ci_pending")
                self.assertEqual(summary["dispatched"][0]["reason"], "ci_pending")
                self.assertEqual(summary["dispatched"][0]["verdict"], "PENDING")
                self.assertIs(summary["dispatched"][0]["redispatch_requested"], True)

                summary3 = run_poll(
                    {
                        "ok": False,
                        "verdict": "ERROR",
                        "error_code": "ci_not_green",
                        "step": "ci_check",
                        "check_runs": [],
                    }
                )
                self.assertIs(summary3["ok"], False)
                self.assertEqual(summary3["error_code"], "ci_not_green")
                self.assertEqual(summary3["step"], "ci_check")
                self.assertEqual(len(summary3["dispatched"]), 1)
                self.assertIs(summary3["dispatched"][0]["ok"], False)
                self.assertEqual(
                    summary3["dispatched"][0]["error_code"], "ci_not_green"
                )
                self.assertEqual(summary3["dispatched"][0]["error"], "ci_not_green")
                self.assertEqual(summary3["dispatched"][0]["step"], "ci_check")
                self.assertIs(
                    summary3["dispatched"][0]["redispatch_requested"], True
                )
                self.assertNotIn("review_dispatch_failed", json.dumps(summary3))
        finally:
            _stop_server(server, thread)

    def test_call_author_lane_surfaces_argument_and_http_error_details_scrubbed(self):
        with self.assertRaises(author_job.AuthorJobError) as caught:
            author_job.call_author_lane(
                "http://127.0.0.1:18790",
                sov_agent_token="tok",
                owner="sovereignworks",
                repo="sov-agent",
                branch="",
                story_id="85d0e8c8",
                prompt="p",
            )
        exc = caught.exception
        self.assertEqual(exc.code, "author_call_failed")
        self.assertEqual(exc.step, "call_author_lane")
        self.assertEqual(getattr(exc, "detail", None), "missing_branch")

        with self.assertRaises(author_job.AuthorJobError) as caught:
            author_job.call_author_lane(
                "http://127.0.0.1:18790",
                sov_agent_token="tok",
                owner="sovereignworks",
                repo="sov-agent",
                branch="sovworks/85d0e8c8",
                story_id="",
                prompt="p",
            )
        exc = caught.exception
        self.assertEqual(exc.code, "author_call_failed")
        self.assertEqual(exc.step, "call_author_lane")
        self.assertEqual(getattr(exc, "detail", None), "missing_story_id")

        with self.assertRaises(author_job.AuthorJobError) as caught:
            author_job.call_author_lane(
                "http://127.0.0.1:18790",
                sov_agent_token="",
                owner="sovereignworks",
                repo="sov-agent",
                branch="sovworks/85d0e8c8",
                story_id="85d0e8c8",
                prompt="p",
            )
        exc = caught.exception
        self.assertEqual(exc.code, "author_call_failed")
        self.assertEqual(exc.step, "call_author_lane")
        self.assertEqual(getattr(exc, "detail", None), "invalid_broker_token")

        server, thread, url = _start_server(_ForbiddenHandler)
        try:
            with self.assertRaises(author_job.AuthorJobError) as caught:
                author_job.call_author_lane(
                    url,
                    sov_agent_token="secret-tok-xyz123",
                    owner="sovereignworks",
                    repo="sov-agent",
                    branch="sovworks/85d0e8c8",
                    story_id="85d0e8c8f33b4dadba687b28ec70aa6b",
                    prompt="fix",
                )
            exc = caught.exception
            self.assertEqual(exc.code, "author_call_failed")
            self.assertEqual(exc.step, "call_author_lane")
            detail = getattr(exc, "detail", "") or ""
            self.assertIn("http_403", detail)
            self.assertIn("forbidden", detail)
            self.assertIn("BROKER_MARKER_SENSITIVE_PROMPT_403", detail)
            self.assertNotIn("secret-tok-xyz123", detail)
        finally:
            _stop_server(server, thread)

    def test_build_author_prompt_omits_multiline_bearer_literal_matching_broker_privacy_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            docs = ws / "docs"
            docs.mkdir(parents=True)
            (docs / "capacity_spec.md").write_text(
                "explicit_only lane flag in capacity snapshot\n", encoding="utf-8"
            )
            (docs / "redaction_note.md").write_text(
                "fake_bearer = bearer\n        redacted = redact_known_secrets('tok=')\n",
                encoding="utf-8",
            )
            prompt = author_job.build_author_prompt(
                {
                    "id": "85d0e8c8f33b4dadba687b28ec70aa6b",
                    "title": "explicit_only",
                    "body": "capacity explicit_only redaction_note",
                },
                repo="sov-agent",
                workspace=ws,
            )
            self.assertIn(
                "--- docs/redaction_note.md [omitted: contains privacy-filtered literal] ---",
                prompt,
            )
            self.assertIn("docs/capacity_spec.md", prompt)
            self.assertIn("explicit_only lane flag", prompt)
            self.assertIsNone(
                re.search(r"\b(?:Basic|Bearer)\s+[A-Za-z0-9._~+/-]{8,}", prompt, re.I)
            )

    def test_rework_call_payload_accepted_by_real_broker_v1_calls_schema(self):
        _BrokerSchemaHandler.captured_payloads = []
        self.assertEqual(
            _validate_v1_calls_payload({"prompt": "x", "wait_s": "bad"}),
            (400, "invalid_request"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            docs = ws / "docs"
            docs.mkdir(parents=True)
            (docs / "capacity_spec.md").write_text(
                "explicit_only lane flag in capacity snapshot\n", encoding="utf-8"
            )
            (docs / "redaction_note.md").write_text(
                "fake_bearer = bearer\n        redacted = redact_known_secrets('tok=')\n",
                encoding="utf-8",
            )
            prompt = author_job.build_author_prompt(
                {
                    "id": "85d0e8c8f33b4dadba687b28ec70aa6b",
                    "title": "explicit_only",
                    "body": (
                        "capacity explicit_only redaction_note "
                        "CI REWORK ci_not_green review/cross-family failure"
                    ),
                },
                repo="sov-agent",
                workspace=ws,
            )
            server, thread, url = _start_server(_BrokerSchemaHandler)
            try:
                try:
                    result = author_job.call_author_lane(
                        url,
                        sov_agent_token="fake-agent-tok",
                        owner="sovereignworks",
                        repo="sov-agent",
                        branch="sovworks/85d0e8c8",
                        story_id="85d0e8c8f33b4dadba687b28ec70aa6b",
                        prompt=prompt,
                        author_family="openai",
                        poll_interval_s=0.01,
                    )
                except author_job.AuthorJobError as exc:
                    self.fail(
                        f"call_author_lane failed: {exc.code} "
                        f"detail={getattr(exc, 'detail', None)}"
                    )
                self.assertEqual(result["call_id"], NEW_CALL_ID)
                self.assertEqual(result["author_family"], "openai")
                self.assertEqual(len(_BrokerSchemaHandler.captured_payloads), 1)
                captured_payload = _BrokerSchemaHandler.captured_payloads[0]
                payload = captured_payload
                self.assertEqual(
                    _validate_v1_calls_payload(captured_payload), (202, "ok")
                )
                self.assertEqual(
                    payload["select"], {"review_tier": "top", "family": "openai"}
                )
                self.assertEqual(payload["target_repo"], "sovereignworks/sov-agent")
                self.assertEqual(payload["target_branch"], "sovworks/85d0e8c8")
                self.assertEqual(
                    payload["story_id"], "85d0e8c8f33b4dadba687b28ec70aa6b"
                )
                self.assertIsNotNone(
                    re.fullmatch(r"[0-9a-f]{64}", payload["idempotency_key"])
                )
            finally:
                _stop_server(server, thread)


if __name__ == "__main__":
    unittest.main()

