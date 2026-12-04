import json
import os
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sov_qa.pr_picker import fetch_open_prs_with_etag, has_current_review_check, pick_review_candidates
from sov_qa.read_token import (
    DEFAULT_MIRROR_ROOT,
    ReadTokenError,
    mint_read_token,
    scoped_read_token,
)
from sov_qa.review_job import ReviewJobError, run_review_job_for_pr
from sov_qa.safety_poll import record_webhook_seen, run_safety_poll_sweep

OWNER = "test-owner"
REPO = "test-repo"
READ_TOKEN = "tok_" + "read_test_1234567890"
REVIEW_TOKEN = "tok_" + "review_test_1234567890"
AGENT_TOKEN = "tok_" + "agent_test_1234567890"
SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
SHA_D = "d" * 40
SHA_E = "e" * 40
SHA_F = "f" * 40
SHA_OLD = "9" * 40
OLD_UPDATED = "2020-01-01T00:00:00Z"


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _pr(number, sha, *, draft=False, state="open", updated=OLD_UPDATED, login="author-one", labels=None):
    return {
        "number": number,
        "draft": draft,
        "state": state,
        "title": "pr-%s" % number,
        "updated_at": updated,
        "created_at": updated,
        "user": {"login": login},
        "labels": [{"name": "sovworks-auto"}] if labels is None else labels,
        "head": {"sha": sha, "ref": "feature-%s" % number},
        "base": {"sha": SHA_F, "ref": "main"},
    }


def _check(sha, *, app_id=6029924, name="review/cross-family", status="completed", head_sha=None):
    return {
        "id": 1,
        "name": name,
        "status": status,
        "conclusion": "success",
        "head_sha": sha if head_sha is None else head_sha,
        "app": {"id": app_id},
    }


class GitHubStub:
    def __init__(self):
        self.lock = threading.Lock()
        self.pr_list = []
        self.details = {}
        self.files = {}
        self.check_runs = {}
        self.posts = []
        self.requests = []
        self.delete_count = 0
        self.check_run_gets = 0
        self.etag = '"v1"'
        self.api_base = ""
        self.allowed_hosts = {"127.0.0.1"}
        self.opener = _opener()
        self._server = None
        self._thread = None

    def close(self):
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)


def _start_github_stub():
    stub = GitHubStub()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send(self, code, obj=None, extra=None):
            body = b"" if obj is None else json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if body:
                self.wfile.write(body)
            self.close_connection = True

        def _record(self, method, parsed, body=None):
            with stub.lock:
                stub.requests.append({"method": method, "path": parsed.path, "query": parsed.query, "body": body})

        def do_DELETE(self):
            parsed = urllib.parse.urlparse(self.path)
            self._record("DELETE", parsed)
            if parsed.path == "/installation/token":
                with stub.lock:
                    stub.delete_count += 1
                self._send(204)
            else:
                self._send(404, {})

        def do_PUT(self):
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw.decode("utf-8")) if raw else None
            self._record("PUT", parsed, body)
            self._send(405, {})

        def do_PATCH(self):
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw.decode("utf-8")) if raw else None
            self._record("PATCH", parsed, body)
            self._send(405, {})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            payload = json.loads(raw.decode("utf-8"))
            self._record("POST", parsed, payload)
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) == 4 and parts[0] == "repos" and parts[3] == "check-runs":
                with stub.lock:
                    stub.posts.append(payload)
                self._send(201, {"id": 77, "name": payload.get("name"), "head_sha": payload.get("head_sha"), "status": payload.get("status"), "conclusion": payload.get("conclusion")})
            else:
                self._send(404, {})

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            self._record("GET", parsed)
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) < 3 or parts[0] != "repos":
                self._send(404, {})
                return
            rest = parts[3:]
            if rest == ["pulls"]:
                if self.headers.get("If-None-Match") == stub.etag:
                    self._send(304, None, {"ETag": stub.etag})
                    return
                with stub.lock:
                    data = list(stub.pr_list)
                self._send(200, data, {"ETag": stub.etag})
                return
            if len(rest) == 2 and rest[0] == "pulls":
                number = int(rest[1])
                with stub.lock:
                    detail = stub.details.get(number)
                self._send(200, detail if detail is not None else _pr(number, SHA_A))
                return
            if len(rest) == 3 and rest[0] == "pulls" and rest[2] == "files":
                number = int(rest[1])
                with stub.lock:
                    names = list(stub.files.get(number, ["src/app.py"]))
                self._send(200, [{"filename": name, "status": "modified"} for name in names])
                return
            if len(rest) == 3 and rest[0] == "commits" and rest[2] == "check-runs":
                sha = rest[1]
                with stub.lock:
                    stub.check_run_gets += 1
                    runs = list(stub.check_runs.get(sha, []))
                self._send(200, {"total_count": len(runs), "check_runs": runs})
                return
            self._send(200, [])

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stub._server = server
    stub._thread = thread

    class _GetUrlPreservingResponse:
        """Wrap a loopback response so geturl() reports the production URL."""

        def __init__(self, raw_response, url):
            self._raw_response = raw_response
            self._url = url

        def geturl(self):
            return self._url

        def getcode(self):
            return self._raw_response.getcode()

        def read(self, *args, **kwargs):
            return self._raw_response.read(*args, **kwargs)

        def readline(self, *args, **kwargs):
            return self._raw_response.readline(*args, **kwargs)

        def readlines(self, *args, **kwargs):
            return self._raw_response.readlines(*args, **kwargs)

        def info(self):
            return self._raw_response.info()

        def close(self):
            return self._raw_response.close()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self.close()
            return False

        def __getattr__(self, name):
            return getattr(self._raw_response, name)

    class _LoopbackOpener:
        """Rewrite only https://127.0.0.1:<port> traffic to the loopback server."""

        def __init__(self, base_url):
            self.base_url = base_url.rstrip("/")
            self._netloc = urllib.parse.urlsplit(self.base_url).netloc
            self._real_base_url = "http://" + self._netloc

        def open(self, request, timeout=None, **kwargs):
            if isinstance(request, str):
                request = urllib.request.Request(request, method="GET")
            original_url = request.full_url
            parts = urllib.parse.urlsplit(original_url)
            if parts.scheme == "https" and parts.netloc == self._netloc:
                target = self._real_base_url + parts.path
                if parts.query:
                    target += "?" + parts.query
            else:
                target = original_url
            forwarded = urllib.request.Request(
                target,
                data=request.data,
                method=request.get_method(),
                headers=dict(request.header_items()),
            )
            try:
                if timeout is None:
                    raw_response = _opener().open(forwarded)
                else:
                    raw_response = _opener().open(forwarded, timeout=timeout)
            except urllib.error.HTTPError as exc:
                exc.url = original_url
                raise
            return _GetUrlPreservingResponse(raw_response, original_url)

        __call__ = open

    port = server.server_address[1]
    stub.api_base = "https://127.0.0.1:%s" % port
    stub.allowed_hosts = {"127.0.0.1"}
    stub.opener = _LoopbackOpener(stub.api_base)
    return stub


def _write_script(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    os.chmod(path, 0o755)
    return str(path)


def _good_script(tmp_path):
    return _write_script(tmp_path, "read-token-good", "#!/usr/bin/env python3\nprint(\"tok_\" + \"read_test_1234567890\")\n")


def _review_fn(verdict="APPROVE", reviewer_family="claude", author_family="codex", call_id="call-1"):
    def fn(snapshot):
        return {"ok": True, "author_family": author_family, "review": {"verdict": verdict, "summary": "looks good", "reviewer_family": reviewer_family, "reviewer_call_id": call_id}}
    return fn


def _run_review(github, number, *, review_fn, expected=None):
    return run_review_job_for_pr(OWNER, REPO, number, read_token=READ_TOKEN, review_app_token=REVIEW_TOKEN, sov_agent_token=AGENT_TOKEN, review_fn=review_fn, require_author_binding=False, expected_head_sha=expected, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)


class TestStep2ReviewPickerAndSafetyPoll(unittest.TestCase):
    def setUp(self):
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.tmp_path = Path(self._tmp_dir.name)
        self.github = _start_github_stub()
        self.addCleanup(self.github.close)

    def _assert_no_merge_or_deploy(self, github):
        self.assertFalse(any(r["method"] in ("PUT", "PATCH") or "/merge" in r["path"] or "/deploy" in r["path"] for r in github.requests))
        self.assertTrue(all(r["path"].endswith("/check-runs") for r in github.requests if r["method"] == "POST"))

    def test_scoped_token_revokes_on_success_and_on_exception(self):
        github = self.github
        tmp_path = self.tmp_path
        cmd = (_good_script(tmp_path),)
        with scoped_read_token(cmd=cmd, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts) as token:
            self.assertEqual(token, READ_TOKEN)
        self.assertEqual(github.delete_count, 1)
        with self.assertRaisesRegex(RuntimeError, "boom"):
            with scoped_read_token(cmd=cmd, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts):
                raise RuntimeError("boom")
        self.assertEqual(github.delete_count, 2)

    def test_mint_fails_closed_on_nonzero_and_empty(self):
        tmp_path = self.tmp_path
        bad = (_write_script(tmp_path, "read-token-bad", "#!/usr/bin/env python3\nimport sys\nsys.exit(3)\n"),)
        empty = (_write_script(tmp_path, "read-token-empty", "#!/usr/bin/env python3\nprint()\n"),)
        with self.assertRaises(ReadTokenError):
            mint_read_token(cmd=bad)
        with self.assertRaises(ReadTokenError):
            mint_read_token(cmd=empty)

    def test_etag_304_zero_quota_short_circuit(self):
        github = self.github
        github.pr_list = [_pr(11, SHA_A)]
        github.check_runs[SHA_A] = []
        first = fetch_open_prs_with_etag(OWNER, REPO, github_token=READ_TOKEN, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)
        self.assertIs(first["not_modified"], False)
        self.assertEqual(first["etag"], '"v1"')
        candidates = pick_review_candidates(OWNER, REPO, first["prs"], github_token=READ_TOKEN, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)
        self.assertEqual([c["pr"] for c in candidates], [11])
        self.assertGreaterEqual(github.check_run_gets, 1)
        github.check_run_gets = 0
        second = fetch_open_prs_with_etag(OWNER, REPO, github_token=READ_TOKEN, etag=first["etag"], opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)
        self.assertIs(second["not_modified"], True)
        self.assertIsNone(second["prs"])
        self.assertEqual(second["status"], 304)
        self.assertEqual(github.check_run_gets, 0)
        state_path = self.tmp_path / "state.json"
        dispatch_calls = 0

        def _dispatch(candidate, *, read_token):
            nonlocal dispatch_calls
            dispatch_calls += 1
            github.check_runs[SHA_A] = [_check(SHA_A, app_id=6029924)]
            return {"ok": True, "pr": candidate["pr"]}

        cmd = (_good_script(self.tmp_path),)
        first_sweep = run_safety_poll_sweep(OWNER, [REPO], state_path=state_path, review_dispatch_fn=_dispatch, missed_issue_fn=lambda event: None, missed_log_path=self.tmp_path / "missed.jsonl", read_token_cmd=cmd, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts, grace_s=30.0, now_fn=lambda: 1700003600.0)
        self.assertEqual(first_sweep["candidates_found"], 1)
        self.assertEqual(dispatch_calls, 1)
        second = run_safety_poll_sweep(OWNER, [REPO], state_path=state_path, review_dispatch_fn=_dispatch, missed_issue_fn=lambda event: None, missed_log_path=self.tmp_path / "missed.jsonl", read_token_cmd=cmd, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts, grace_s=30.0, now_fn=lambda: 1700003600.0)
        self.assertEqual(second["candidates_found"], 0)
        self.assertEqual(second["dispatched"], [])
        github.check_run_gets = 0
        third = run_safety_poll_sweep(OWNER, [REPO], state_path=state_path, review_dispatch_fn=_dispatch, missed_issue_fn=lambda event: None, missed_log_path=self.tmp_path / "missed.jsonl", read_token_cmd=cmd, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts, grace_s=30.0, now_fn=lambda: 1700003600.0)
        self.assertEqual(third["not_modified"], 1)
        self.assertEqual(third["candidates_found"], 0)
        self.assertEqual(third["dispatched"], [])
        self.assertEqual(github.check_run_gets, 0)
        self.assertEqual(dispatch_calls, 1)

    def test_picker_refuses_blocked_repos(self):
        github = self.github
        for repo in ("gateway-checks",):
            with self.assertRaises(Exception):
                fetch_open_prs_with_etag(OWNER, repo, github_token=READ_TOKEN, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)
            with self.assertRaises(Exception):
                pick_review_candidates(OWNER, repo, [], github_token=READ_TOKEN, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)

    def test_picker_exact_sha_and_app_enforcement(self):
        github = self.github
        prs = [_pr(21, SHA_A), _pr(22, SHA_B), _pr(23, SHA_C), _pr(24, SHA_D, draft=True), _pr(25, SHA_E, state="closed")]
        github.check_runs[SHA_A] = [_check(SHA_A, app_id=6029924)]
        github.check_runs[SHA_B] = [_check(SHA_B, app_id=999999)]
        github.check_runs[SHA_C] = [_check(SHA_C, app_id=6029924, head_sha=SHA_OLD)]
        picked = pick_review_candidates(OWNER, REPO, prs, github_token=READ_TOKEN, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)
        self.assertEqual([c["pr"] for c in picked], [22, 23])
        self.assertEqual(picked[0]["head_sha"], SHA_B)
        self.assertEqual(picked[1]["head_sha"], SHA_C)

    def test_review_approve_posts_success_exact_sha_no_merge(self):
        github = self.github
        github.details[31] = _pr(31, SHA_A)
        github.files[31] = ["src/app.py"]
        result = _run_review(github, 31, review_fn=_review_fn(), expected=SHA_A)
        self.assertIs(result["ok"], True)
        self.assertEqual(len(github.posts), 1)
        post = github.posts[0]
        self.assertEqual(post["name"], "review/cross-family")
        self.assertEqual(post["head_sha"], SHA_A)
        self.assertEqual(post["conclusion"], "success")
        self.assertIn("claude", post["output"]["summary"])
        self.assertIn("call-1", post["output"]["summary"])
        self._assert_no_merge_or_deploy(github)

    def test_review_same_family_posts_failure(self):
        github = self.github
        github.details[32] = _pr(32, SHA_A)
        github.files[32] = ["src/app.py"]
        result = _run_review(github, 32, review_fn=_review_fn(reviewer_family="codex", author_family="codex"))
        self.assertIs(result["ok"], False)
        self.assertEqual(github.posts[-1]["conclusion"], "failure")
        self.assertEqual(github.posts[-1]["head_sha"], SHA_A)
        self._assert_no_merge_or_deploy(github)

    def test_review_protected_path_posts_failure(self):
        github = self.github
        github.details[33] = _pr(33, SHA_A)
        github.files[33] = [".github/workflows/ci.yml"]
        result = _run_review(github, 33, review_fn=_review_fn())
        self.assertIs(result["ok"], False)
        self.assertEqual(github.posts[-1]["conclusion"], "failure")
        self._assert_no_merge_or_deploy(github)

    def test_review_rejected_posts_failure(self):
        github = self.github
        github.details[34] = _pr(34, SHA_A)
        github.files[34] = ["src/app.py"]
        result = _run_review(github, 34, review_fn=_review_fn(verdict="REQUEST_CHANGES"))
        self.assertIs(result["ok"], False)
        self.assertEqual(github.posts[-1]["conclusion"], "failure")
        self._assert_no_merge_or_deploy(github)

    def test_review_head_drift_fails_closed(self):
        github = self.github
        github.details[35] = _pr(35, SHA_A)
        github.files[35] = ["src/app.py"]
        with self.assertRaises(ReviewJobError) as pre_ctx:
            _run_review(github, 35, review_fn=_review_fn(), expected=SHA_F)
        self.assertIn("review_head_drift", str(pre_ctx.exception))
        self.assertEqual(github.posts, [])
        self._assert_no_merge_or_deploy(github)
        github.details[35] = _pr(35, SHA_A)

        def _drift_review_fn(snapshot):
            github.details[35] = _pr(35, SHA_B)
            return _review_fn()(snapshot)

        result = _run_review(github, 35, review_fn=_drift_review_fn, expected=SHA_A)
        self.assertTrue(all(p["head_sha"] == SHA_A for p in github.posts))
        self.assertFalse(any(p["head_sha"] == SHA_B for p in github.posts))
        self.assertIs(has_current_review_check(OWNER, REPO, SHA_B, github_token=READ_TOKEN, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts), False)
        picked_after = pick_review_candidates(OWNER, REPO, [_pr(35, SHA_B)], github_token=READ_TOKEN, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)
        self.assertEqual([c["pr"] for c in picked_after], [35])
        self.assertEqual(picked_after[0]["head_sha"], SHA_B)
        self._assert_no_merge_or_deploy(github)

    def test_deliberately_dropped_event_drill(self):
        github = self.github
        tmp_path = self.tmp_path
        self.assertEqual(DEFAULT_MIRROR_ROOT, "/var/lib/sovworks/mirrors/sovereignworks")
        sha101 = SHA_A
        sha102 = SHA_B
        github.pr_list = [_pr(101, sha101), _pr(102, sha102)]
        github.details[101] = _pr(101, sha101)
        github.details[102] = _pr(102, sha102)
        github.files[101] = ["src/app.py"]
        github.files[102] = ["src/app.py"]
        github.check_runs[sha101] = []
        github.check_runs[sha102] = []
        state_path = tmp_path / "state.json"
        missed_log = tmp_path / "missed.jsonl"
        record_webhook_seen(state_path, REPO, 101, sha101, delivery_id="delivery-101", seen_at=1700000000.0)
        alerts = []

        def dispatch(candidate, *, read_token):
            return run_review_job_for_pr(candidate["owner"], candidate["repo"], candidate["pr"], read_token=read_token, review_app_token=REVIEW_TOKEN, sov_agent_token=AGENT_TOKEN, review_fn=_review_fn(call_id="call-%s" % candidate["pr"]), require_author_binding=False, expected_head_sha=candidate["head_sha"], opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts)

        cmd = (_good_script(tmp_path),)
        summary = run_safety_poll_sweep(OWNER, [REPO], state_path=state_path, review_dispatch_fn=dispatch, missed_issue_fn=alerts.append, missed_log_path=missed_log, read_token_cmd=cmd, opener=github.opener, api_base=github.api_base, allowed_hosts=github.allowed_hosts, grace_s=30.0, now_fn=lambda: 1700003600.0)
        missed = summary["missed_events"]
        self.assertEqual([e["pr"] for e in missed], [102])
        self.assertEqual(missed[0]["kind"], "missed_webhook_event")
        self.assertEqual(missed[0]["head_sha"], sha102)
        state = json.loads(state_path.read_bytes().decode("utf-8"))
        self.assertEqual([e["pr"] for e in state["missed_events"]], [102])
        lines = [line for line in missed_log.read_bytes().decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["pr"], 102)
        self.assertEqual([e["pr"] for e in alerts], [102])
        self.assertTrue(any(p["head_sha"] == sha102 and p["conclusion"] == "success" for p in github.posts))
        self.assertFalse(any(e["pr"] == 101 for e in state["missed_events"]))
        self.assertGreaterEqual(github.delete_count, 1)


if __name__ == "__main__":
    unittest.main()
