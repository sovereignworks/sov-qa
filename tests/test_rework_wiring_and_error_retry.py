import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import urllib.request
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase, main as unittest_main, mock

from sov_qa import author_job, safety_poll
from sov_qa.pr_picker import pick_review_candidates

_REAL_OPENER = urllib.request.build_opener()

SHA1 = "1111111111111111111111111111111111111111"
SHA2 = "2222222222222222222222222222222222222222"
SHA3 = "3333333333333333333333333333333333333333"
AUTHOR_CALL_ID = "a" * 32
NEW_CALL_ID = "c" * 32


class _LocalOpener:
    def __init__(self, base_url):
        self._base_url = base_url.rstrip("/")

    def open(self, request, data=None, timeout=30):
        if isinstance(request, str):
            url = request
            method = "POST" if data is not None else "GET"
            headers = {}
            body = data
        else:
            url = request.full_url
            method = request.get_method()
            headers = dict(request.header_items())
            body = request.data
            if data is not None:
                body = data
        local = urllib.parse.urlparse(self._base_url)
        parsed = urllib.parse.urlparse(url)
        url = urllib.parse.urlunparse(
            (local.scheme, local.netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
        )
        real_request = urllib.request.Request(
            url, data=body, method=method
        )
        for key, value in headers.items():
            real_request.add_header(key, value)
        return _REAL_OPENER.open(real_request, timeout=timeout)


def _error_check(check_id, sha):
    return {
        "id": check_id,
        "name": "review/cross-family",
        "status": "completed",
        "conclusion": "failure",
        "head_sha": sha,
        "app": {"id": 6029924},
        "output": {
            "title": "review/cross-family: ERROR",
            "summary": (
                f"head_sha: {sha}\n"
                "verdict: ERROR\n"
                "reviewer_family: unavailable\n"
                "reviewer_call_id: unavailable\n"
                "author_family: openai\n"
                "\nreview_failed"
            ),
        },
    }


def _rework_check(check_id, sha):
    return {
        "id": check_id,
        "name": "review/cross-family",
        "status": "completed",
        "conclusion": "failure",
        "head_sha": sha,
        "app": {"id": 6029924},
        "output": {
            "title": "review/cross-family: REWORK",
            "summary": (
                f"head_sha: {sha}\n"
                "verdict: REWORK\n"
                "reviewer_family: ci\n"
                "reviewer_call_id: ci_not_green\n"
                "\nci_not_green"
            ),
        },
    }


def _approve_check(check_id, sha):
    return {
        "id": check_id,
        "name": "review/cross-family",
        "status": "completed",
        "conclusion": "success",
        "head_sha": sha,
        "app": {"id": 6029924},
        "output": {
            "title": "review/cross-family: APPROVE",
            "summary": (
                f"head_sha: {sha}\n"
                "verdict: APPROVE\n"
                "reviewer_family: anthropic\n"
                "reviewer_call_id: review-call-1\n"
                "author_family: openai\n"
                "\napproved"
            ),
        },
    }


def _pr(number, sha):
    return {
        "number": number,
        "state": "open",
        "base": {"sha": "0" * 40, "ref": "main"},
        "head": {"sha": sha, "ref": "sovworks/85d0e8c8"},
        "updated_at": "2023-11-14T22:13:25Z",
        "labels": [{"name": "sovworks-auto"}],
        "title": f"PR {number}",
        "body": "",
    }


def _serve(handler_class):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


def _stop(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=10)


def _git(args, cwd):
    subprocess.run(
        ["git"] + args, cwd=str(cwd), check=True,
        capture_output=True, text=True, timeout=60,
    )


def _git_out(args, cwd):
    result = subprocess.run(
        ["git"] + args, cwd=str(cwd), check=True,
        capture_output=True, text=True, timeout=60,
    )
    return result.stdout.strip()


class TestReworkWiringAndErrorRetry(TestCase):

    def test_pick_review_candidates_retries_error_only_head_with_cap_and_skips_rework_or_approve(self):
        pr10 = _pr(10, SHA1)
        pr11 = _pr(11, SHA2)
        pr12 = _pr(12, SHA3)
        state = {"errors_on_sha1": 1}

        def checks_for(sha):
            if sha == SHA1:
                return [_error_check(100 + i, SHA1) for i in range(state["errors_on_sha1"])]
            if sha == SHA2:
                return [_error_check(200, SHA2), _rework_check(201, SHA2)]
            return [_approve_check(300, SHA3)]

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _send_json(self, payload, status=200):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = urllib.parse.urlparse(self.path).path
                if path == "/repos/sovereignworks/sov-agent/pulls":
                    self._send_json([pr10, pr11, pr12])
                    return
                for number, sha in ((10, SHA1), (11, SHA2), (12, SHA3)):
                    prefix = f"/repos/sovereignworks/sov-agent/commits/{sha}/check-runs"
                    if path == prefix or path.startswith(prefix):
                        self._send_json({"check_runs": checks_for(sha)})
                        return
                    suffix = f"/repos/sovereignworks/sov-agent/pulls/{number}"
                    if path == suffix:
                        self._send_json(_pr(number, sha))
                        return
                self._send_json({"check_runs": []})

        server, thread, url = _serve(Handler)
        try:
            opener = _LocalOpener(url)

            def pick():
                return pick_review_candidates(
                    "sovereignworks", "sov-agent", [pr10, pr11, pr12],
                    github_token="fake-read-tok", opener=opener,
                )

            def numbers(candidates):
                found = []
                for item in candidates:
                    if isinstance(item, dict):
                        found.append(item.get("number", item.get("pr")))
                    else:
                        found.append(getattr(item, "number", getattr(item, "pr", item)))
                return found

            state["errors_on_sha1"] = 1
            first = numbers(pick())
            self.assertIn(10, first)
            self.assertNotIn(11, first)
            self.assertNotIn(12, first)

            state["errors_on_sha1"] = 2
            second = numbers(pick())
            self.assertIn(10, second)
            self.assertNotIn(11, second)
            self.assertNotIn(12, second)

            state["errors_on_sha1"] = 3
            third = numbers(pick())
            self.assertNotIn(10, third)
            self.assertNotIn(11, third)
            self.assertNotIn(12, third)

            rework = author_job.find_rework_candidates(
                "sovereignworks", "sov-agent", [pr10, pr11, pr12],
                check_runs_by_sha={
                    SHA1: [_error_check(100, SHA1)],
                    SHA2: [_error_check(200, SHA2), _rework_check(201, SHA2)],
                    SHA3: [_approve_check(300, SHA3)],
                },
            )
            rework_numbers = numbers(list(rework))
            self.assertNotIn(10, rework_numbers)
            self.assertIn(11, rework_numbers)
            self.assertNotIn(12, rework_numbers)
        finally:
            _stop(server, thread)

    def test_safety_poll_bypasses_stale_etag_when_redispatch_requested_for_error_head(self):
        pr49 = _pr(49, SHA1)
        pr49["head"] = {"sha": SHA1, "ref": "sovworks/85d0e8c8"}
        stale_error = _error_check(490, SHA1)
        record = {"dispatch_calls": 0}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _send_json(self, payload, status=200):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = urllib.parse.urlparse(self.path).path
                if path == "/repos/sovereignworks/sov-agent/pulls":
                    if self.headers.get("If-None-Match") == '"stale-etag"':
                        self.send_response(304)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self._send_json([pr49])
                    return
                if path == f"/repos/sovereignworks/sov-agent/commits/{SHA1}/check-runs":
                    self._send_json({"check_runs": [stale_error]})
                    return
                self._send_json([])

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                if "/dispatches" in self.path:
                    record["dispatch_calls"] += 1
                self._send_json({"ok": True}, status=201)

        server, thread, url = _serve(Handler)
        tmp = tempfile.TemporaryDirectory()
        try:
            root = Path(tmp.name)
            state_path = root / "poll-state.json"
            state_path.write_text(json.dumps({
                "etags": {"sov-agent": '"stale-etag"'},
                "dispatched": {
                    f"sov-agent:49:{SHA1}": {
                        "repo": "sov-agent",
                        "pr": 49,
                        "head_sha": SHA1,
                        "ok": False,
                        "redispatch_requested": True,
                    }
                },
                "missed_events": [],
                "webhook_seen": {},
            }), encoding="utf-8")
            opener = _LocalOpener(url)

            def dispatch(candidate, *, read_token):
                record["dispatch_calls"] += 1
                return {"ok": True, "pr": candidate["pr"]}

            result = safety_poll.run_safety_poll_sweep(
                "sovereignworks", ["sov-agent"],
                state_path=state_path, review_dispatch_fn=dispatch,
                github_token="fake-read-tok", opener=opener, grace_s=0.0,
            )
            if isinstance(result, dict):
                candidates_found = result.get(
                    "candidates_found", result.get("candidates", 0)
                )
                if isinstance(candidates_found, (list, tuple)):
                    candidates_found = len(candidates_found)
                dispatch_calls = result.get(
                    "dispatch_calls", result.get("dispatched", record["dispatch_calls"])
                )
                if isinstance(dispatch_calls, (list, tuple)):
                    dispatch_calls = len(dispatch_calls)
            elif isinstance(result, (list, tuple)) and len(result) >= 2:
                candidates_found = result[0]
                dispatch_calls = result[1]
                if isinstance(candidates_found, (list, tuple)):
                    candidates_found = len(candidates_found)
            else:
                candidates_found = getattr(result, "candidates_found", 0)
                dispatch_calls = getattr(
                    result, "dispatch_calls", record["dispatch_calls"]
                )
                if isinstance(candidates_found, (list, tuple)):
                    candidates_found = len(candidates_found)
            self.assertEqual(1, candidates_found)
            self.assertEqual(1, dispatch_calls)
            self.assertEqual(1, record["dispatch_calls"])
        finally:
            _stop(server, thread)
            tmp.cleanup()

    def _setup_mirror(self, root):
        work = root / "work"
        work.mkdir(parents=True)
        _git(["init", "-b", "main"], work)
        _git(["config", "user.email", "test@example.com"], work)
        _git(["config", "user.name", "Test"], work)
        (work / "README.md").write_text("seed\n", encoding="utf-8")
        _git(["add", "README.md"], work)
        _git(["commit", "-m", "seed"], work)
        _git(["checkout", "-b", "sovworks/85d0e8c8"], work)
        (work / "feature.txt").write_text("VALUE = 1\n", encoding="utf-8")
        _git(["add", "feature.txt"], work)
        _git(["commit", "-m", f"feature\n\nSov-Author-Call-Id: {AUTHOR_CALL_ID}"], work)
        branch_sha = _git_out(["rev-parse", "HEAD"], work)
        _git(["checkout", "main"], work)
        (work / "main_fix.txt").write_text("main fix\n", encoding="utf-8")
        _git(["add", "main_fix.txt"], work)
        _git(["commit", "-m", "main fix"], work)
        main_sha = _git_out(["rev-parse", "HEAD"], work)
        mirror_root = root / "mirrors"
        mirror_root.mkdir()
        bare = mirror_root / "sov-agent.git"
        _git(["clone", "--bare", str(work), str(bare)], root)
        _git(["push", str(bare), "main:main"], work)
        _git(
            ["push", str(bare), "sovworks/85d0e8c8:sovworks/85d0e8c8"], work
        )
        ledger_path = root / "ledger.jsonl"
        ledger_path.write_text("", encoding="utf-8")
        return bare, mirror_root, ledger_path, branch_sha, main_sha

    def _author_server(self, branch_sha, record, label_mode=False):
        pr49 = {
            "number": 49,
            "state": "open",
            "head": {"sha": branch_sha, "ref": "sovworks/85d0e8c8"},
            "labels": [{"name": "sovworks-auto"}],
            "title": "Story 85d0e8c8",
            "body": (
                "Story-Id: 85d0e8c8f33b4dadba687b28ec70aa6b\n"
                f"Sov-Author-Call-Id: {AUTHOR_CALL_ID}\n"
            ),
        }
        rework_check = {
            "id": 4901,
            "name": "review/cross-family",
            "status": "completed",
            "conclusion": "failure",
            "head_sha": branch_sha,
            "app": {"id": 6029924},
            "output": {
                "title": "review/cross-family: REWORK",
                "summary": "ci_not_green test_capacity_reports_explicit_only",
            },
        }

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _send_json(self, payload, status=200):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                return json.loads(raw.decode() or "{}")

            def do_GET(self):
                path = urllib.parse.urlparse(self.path).path
                if path == "/v1/backlog-stories/search":
                    self._send_json({"stories": []})
                    return
                if path == "/repos/sovereignworks/sov-agent/pulls":
                    self._send_json([pr49])
                    return
                if path.startswith("/repos/sovereignworks/") and path.endswith("/pulls"):
                    self._send_json([])
                    return
                if path == f"/repos/sovereignworks/sov-agent/commits/{branch_sha}/check-runs":
                    self._send_json({"check_runs": [rework_check]})
                    return
                if path.startswith("/v1/calls/") and path.endswith("/attestation"):
                    cid = path.split("/")[3]
                    self._send_json({
                        "ok": True, "id": cid, "state": "done",
                        "family": "openai", "caller": "sovworks-author",
                        "target_repo": "sovereignworks/sov-agent",
                        "target_branch": "sovworks/85d0e8c8",
                        "story_id": "85d0e8c8f33b4dadba687b28ec70aa6b",
                        "finished_at": 1700000000.0,
                    })
                    return
                self._send_json({})

            def do_POST(self):
                path = urllib.parse.urlparse(self.path).path
                if path == "/v1/calls":
                    payload = self._read_json()
                    record["broker_posts"].append(payload)
                    ws = record.get("workspace")
                    record["pre_broker_main_fix_exists"] = (
                        bool(ws) and (Path(ws) / "main_fix.txt").is_file()
                    )
                    if ws:
                        parents_line = _git_out(
                            ["rev-list", "--merges", "--parents", "-n", "1", "HEAD"],
                            Path(ws),
                        )
                        record["pre_broker_merge_parents"] = (
                            parents_line.split()[1:] if parents_line else []
                        )
                    else:
                        record["pre_broker_merge_parents"] = []
                    answer = json.dumps({"files": {"feature.txt": "VALUE = 2\n"}})
                    self._send_json({
                        "id": NEW_CALL_ID, "state": "done",
                        "family": "openai", "answer": answer,
                    })
                    return
                if path == "/repos/sovereignworks/sov-agent/issues/49/labels":
                    payload = self._read_json()
                    record["label_posts"].append(payload)
                    self._send_json([{"name": "needs-mark"}], status=200)
                    return
                if path.startswith("/v1/backlog-stories/") or "/stories/" in path:
                    payload = self._read_json()
                    record["agile_updates"].append((path, payload))
                    self._send_json({"ok": True})
                    return
                payload = self._read_json()
                record["other_posts"].append((path, payload))
                self._send_json({"ok": True})

            def do_PATCH(self):
                path = urllib.parse.urlparse(self.path).path
                payload = self._read_json()
                if path == "/repos/sovereignworks/sov-agent/pulls/49":
                    record["patch_bodies"].append(payload)
                    self._send_json({})
                    return
                if "/stories/" in path or "/backlog" in path:
                    record["agile_updates"].append((path, payload))
                    self._send_json({"ok": True})
                    return
                self._send_json({})

            def do_PUT(self):
                path = urllib.parse.urlparse(self.path).path
                payload = self._read_json()
                if "/stories/" in path or "/backlog" in path:
                    record["agile_updates"].append((path, payload))
                self._send_json({"ok": True})

            def do_DELETE(self):
                path = urllib.parse.urlparse(self.path).path
                if path == "/installation/token":
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path == (
                    "/repos/sovereignworks/sov-agent/issues/49/labels/sovworks-auto"
                ):
                    record["label_deletes"].append(path)
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json({}, status=200)

        return Handler

    def _run_author_main(self, url, mirror_root, ledger_path, bare, record, extra_args):
        original_run = subprocess.run
        github_urls = (
            "https://github.com/sovereignworks/sov-agent",
            "https://github.com/sovereignworks/sov-agent.git",
        )

        def fake_build_opener(*args, **kwargs):
            return _LocalOpener(url)

        def wrapping_run(cmd, *args, **kwargs):
            if "clone" in cmd:
                record["workspace"] = cmd[-1]
            new_cmd = [
                str(bare) if str(part) in github_urls else part
                for part in cmd
            ]
            return original_run(new_cmd, *args, **kwargs)

        argv = [
            "--owner", "sovereignworks",
            "--repos", "sov-agent",
            "--agile-url", url,
            "--agent-url", url,
            "--mirror-root", str(mirror_root),
            "--ledger-path", str(ledger_path),
            "--author-token-cmd",
            json.dumps([sys.executable, "-c", "print('fake-author-tok')"]),
            "--read-token-cmd",
            json.dumps([sys.executable, "-c", "print('fake-read-tok')"]),
            "--json",
        ] + extra_args
        stdout = io.StringIO()
        env = {
            "SOVWORKS_AGILE_TOKEN": "fake-agile-tok",
            "SOVWORKS_AGENT_TOKEN": "fake-agent-tok",
        }
        with mock.patch.object(
            urllib.request, "build_opener", side_effect=fake_build_opener
        ), mock.patch.object(
            subprocess, "run", side_effect=wrapping_run
        ), mock.patch.dict(os.environ, env):
            with redirect_stdout(stdout):
                rc = author_job.main(argv)
        return rc, stdout.getvalue()

    def _new_record(self):
        return {
            "broker_posts": [], "patch_bodies": [], "label_posts": [],
            "label_deletes": [], "agile_updates": [], "other_posts": [],
        }

    def test_author_job_main_runs_rework_first_and_merges_origin_main(self):
        tmp = tempfile.TemporaryDirectory()
        record = self._new_record()
        server = None
        thread = None
        try:
            root = Path(tmp.name)
            bare, mirror_root, ledger_path, branch_sha, main_sha = (
                self._setup_mirror(root)
            )
            handler = self._author_server(branch_sha, record)
            server, thread, url = _serve(handler)
            rc, out = self._run_author_main(
                url, mirror_root, ledger_path, bare, record, []
            )
            self.assertEqual(0, rc)
            payload = json.loads(out)
            self.assertIs(True, payload.get("ok"))
            self.assertEqual(1, payload.get("rework"))
            results = payload.get("results", [])
            reworked = [
                r for r in results
                if r.get("action") == "reworked" and r.get("pr") == 49
            ]
            self.assertEqual(1, len(reworked))
            self.assertEqual(1, len(record["broker_posts"]))
            prompt = json.dumps(record["broker_posts"][0])
            self.assertIn("ci_not_green", prompt)
            self.assertIn("test_capacity_reports_explicit_only", prompt)
            self.assertIs(True, record.get("pre_broker_main_fix_exists"))
            self.assertEqual(
                {branch_sha, main_sha},
                set(record.get("pre_broker_merge_parents", [])),
            )
            parents_line = _git_out(
                ["rev-list", "--merges", "--parents", "-n", "1",
                 "sovworks/85d0e8c8"], bare
            )
            parents = parents_line.split()[1:]
            self.assertEqual({branch_sha, main_sha}, set(parents))
            tree_files = _git_out(
                ["ls-tree", "-r", "--name-only", "sovworks/85d0e8c8"], bare
            )
            self.assertIn("main_fix.txt", tree_files)
            self.assertIn("feature.txt", tree_files)
            pushed_feature_result = subprocess.run(
                ["git", "show", "sovworks/85d0e8c8:feature.txt"],
                cwd=str(bare), check=True,
                capture_output=True, text=True, timeout=60,
            )
            pushed_feature = pushed_feature_result.stdout
            self.assertEqual("VALUE = 2\n", pushed_feature)
            rows = [
                json.loads(line)
                for line in ledger_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            rework_rows = [r for r in rows if r.get("action") == "rework"]
            self.assertEqual(1, len(rework_rows))
            self.assertEqual(1, rework_rows[0].get("rework_round"))
        finally:
            if server is not None:
                _stop(server, thread)
            tmp.cleanup()

    def test_author_job_main_enforces_max_rework_round_cap_and_parks(self):
        tmp = tempfile.TemporaryDirectory()
        record = self._new_record()
        server = None
        thread = None
        try:
            root = Path(tmp.name)
            bare, mirror_root, ledger_path, branch_sha, main_sha = (
                self._setup_mirror(root)
            )
            prior = []
            for round_no in (1, 2, 3):
                prior.append(json.dumps({
                    "action": "rework",
                    "repo": "sov-agent",
                    "pr": 49,
                    "story_id": "85d0e8c8f33b4dadba687b28ec70aa6b",
                    "rework_round": round_no,
                }))
            ledger_path.write_text("\n".join(prior) + "\n", encoding="utf-8")
            handler = self._author_server(branch_sha, record, label_mode=True)
            server, thread, url = _serve(handler)
            rc, out = self._run_author_main(
                url, mirror_root, ledger_path, bare, record,
                ["--max-rework-rounds", "3"],
            )
            self.assertEqual(0, rc)
            payload = json.loads(out)
            self.assertIs(True, payload.get("ok"))
            self.assertEqual(1, payload.get("parked"))
            self.assertEqual(0, payload.get("rework"))
            results = payload.get("results", [])
            parked = [
                r for r in results if r.get("action") == "parked_max_rework"
            ]
            self.assertEqual(1, len(parked))
            self.assertEqual(0, len(record["broker_posts"]))
            label_names = json.dumps(record["label_posts"])
            self.assertIn("needs-mark", label_names)
            self.assertEqual(1, len(record["label_deletes"]))
            expected_agile_path = "/v1/backlog-stories/85d0e8c8f33b4dadba687b28ec70aa6b/status"
            matching_agile = [
                payload_item
                for req_path, payload_item in record["agile_updates"]
                if req_path == expected_agile_path
            ]
            self.assertEqual(1, len(matching_agile))
            self.assertEqual("parked", matching_agile[0].get("status"))
            self.assertEqual("sovworks-author", matching_agile[0].get("by"))
            rows = [
                json.loads(line)
                for line in ledger_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            parked_rows = [
                r for r in rows if r.get("action") == "parked_max_rework"
            ]
            self.assertEqual(1, len(parked_rows))
        finally:
            if server is not None:
                _stop(server, thread)
            tmp.cleanup()


if __name__ == "__main__":
    unittest_main()
