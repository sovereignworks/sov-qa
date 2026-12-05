import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sov_qa import author_job, review_job

OWNER = "sovereignworks"
REPO = "sov-agent"
PR = 49
AUTHOR_CALL_ID = "a" * 32
NEW_CALL_ID = "c" * 32
REVIEWER_CALL_ID = "b" * 32
HEAD1 = "1" * 40
HEAD2 = "2" * 40
TEST_ID = "test_capacity_reports_explicit_only"
LOG_TEXT = (
    "FAIL: test_capacity_reports_explicit_only "
    "(test_explicit_only.Tests.test_capacity_reports_explicit_only)\n"
    "----------\n"
    "Traceback (most recent call last):\n"
    "AssertionError: 200 != 401\n"
    + "filler " * 220
    + "\nTAIL_SENTINEL_MUST_BE_TRUNCATED\n"
)


class _LocalOpener:
    def __init__(self, local_url):
        self.local_url = local_url

    def open(self, req, timeout=30.0):
        local = urllib.parse.urlparse(self.local_url)
        parsed = urllib.parse.urlparse(req.full_url)
        fwd_url = urllib.parse.urlunparse((local.scheme, local.netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
        fwd = urllib.request.Request(fwd_url, data=req.data, headers=dict(req.header_items()), method=req.get_method())
        return urllib.request.urlopen(fwd, timeout=timeout)

    def __call__(self, req, timeout=30.0):
        return self.open(req, timeout=timeout)


def _start_server(state):
    requests_log = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, code, payload, content_type="application/json"):
            body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8") if content_type == "application/json" else str(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _record(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            parsed = None
            if raw:
                parsed = json.loads(raw.decode("utf-8"))
            requests_log.append({"method": self.command, "path": self.path, "json": parsed})
            return parsed

        def _pr(self):
            return {
                "number": PR,
                "state": "open",
                "title": "explicit_only",
                "body": "Story-Id: 85d0e8c8f33b4dadba687b28ec70aa6b\nSov-Author-Call-Id: " + AUTHOR_CALL_ID,
                "created_at": "2023-11-14T22:13:25Z",
                "updated_at": "2023-11-14T22:13:25Z",
                "head": {"ref": "sovworks/85d0e8c8", "sha": state["head_sha"]},
                "base": {"ref": "main", "sha": "0" * 40},
                "user": {"login": "sovworks"},
            }

        def do_GET(self):
            requests_log.append({"method": "GET", "path": self.path, "json": None})
            path = urllib.parse.urlparse(self.path).path
            repo_base = f"/repos/{OWNER}/{REPO}"
            if path.startswith("/v1/calls/") and path.endswith("/attestation"):
                call_id = path.split("/")[3]
                self._send(200, {"ok": True, "id": call_id, "state": "done", "family": "openai", "caller": "sovworks-author", "target_repo": "sovereignworks/sov-agent", "target_branch": "sovworks/85d0e8c8", "finished_at": 1700000000.0})
            elif path == repo_base + "/pulls/49":
                self._send(200, self._pr())
            elif path == repo_base + "/pulls/49/files":
                self._send(200, [{"filename": "sov_agent_lite/capacity.py", "status": "modified", "patch": "@@ -1 +1 @@\n-old\n+new"}])
            elif "/commits/" in path and path.endswith("/check-runs"):
                sha = path.split("/commits/")[1].split("/")[0]
                runs = state["check_runs_by_head"].get(sha, [])
                self._send(200, {"total_count": len(runs), "check_runs": runs})
            elif "/check-runs/" in path and path.endswith("/annotations"):
                check_id_part = path.split("/check-runs/", 1)[1].split("/", 1)[0]
                check_id = int(check_id_part) if check_id_part.isdigit() else check_id_part
                annotations_by_check_id = state.get("annotations_by_check_id", {})
                if check_id in annotations_by_check_id:
                    self._send(200, annotations_by_check_id[check_id])
                elif check_id_part in annotations_by_check_id:
                    self._send(200, annotations_by_check_id[check_id_part])
                else:
                    self._send(200, state.get("annotations", []))
            elif "/commits/" in path and path.endswith("/check-suites"):
                sha = path.split("/commits/")[1].split("/")[0]
                self._send(200, {"check_suites": [{"head_sha": sha, "created_at": "2023-11-14T22:13:25Z"}]})
            elif path.startswith(repo_base + "/commits/"):
                sha = path.rsplit("/", 1)[-1]
                self._send(200, {"sha": sha, "commit": {"message": "work\n\nSov-Author-Call-Id: " + AUTHOR_CALL_ID, "committer": {"date": "2023-11-14T22:13:25Z"}}})
            else:
                self._send(200, {})

        def do_POST(self):
            parsed = self._record()
            path = urllib.parse.urlparse(self.path).path
            repo_base = f"/repos/{OWNER}/{REPO}"
            if path == repo_base + "/check-runs":
                body = parsed if isinstance(parsed, dict) else {}
                self._send(201, {"id": 1001, "name": body.get("name", "review/cross-family"), "conclusion": body.get("conclusion"), "head_sha": body.get("head_sha")})
            elif path == "/v1/calls":
                verdict_obj = {
                    "schema_version": 1,
                    "repo": REPO,
                    "pr": PR,
                    "head_sha": state["head_sha"],
                    "base_sha": "0" * 40,
                    "class": "product",
                    "verdict": "GO",
                    "scope": "pr",
                    "reviewer": {
                        "family": "meta",
                        "model": "muse-wonder-1.0",
                        "call_id": REVIEWER_CALL_ID,
                        "author_family": "openai",
                    },
                    "evidence": {
                        "ci": {
                            "run_url": f"https://github.com/{OWNER}/{REPO}/actions/runs/47338473846/job/778",
                            "run_head_sha": state["head_sha"],
                            "conclusion": "success",
                            "gate_stage": "ci",
                            "tested_main_sha": "0" * 40,
                            "integration_result_ref": f"https://github.com/{OWNER}/{REPO}/actions/runs/47338473846/job/778",
                        }
                    },
                    "findings": [],
                }
                self._send(200, {
                    "id": REVIEWER_CALL_ID,
                    "call_id": REVIEWER_CALL_ID,
                    "state": "done",
                    "family": "meta",
                    "model": "muse-wonder-1.0",
                    "lane_key": "muse/muse-sub/muse-wonder-1.0",
                    "review_tier": "top",
                    "selected": {"model_family": "meta", "model": "muse-wonder-1.0", "lane_key": "muse/muse-sub/muse-wonder-1.0", "review_tier": "top"},
                    "answer": json.dumps(verdict_obj),
                })
            else:
                self._send(201, {})

        def do_PATCH(self):
            self._record()
            self._send(200, {})

        def do_DELETE(self):
            self._record()
            self._send(204, b"")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    return server, thread, url, requests_log


def _stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _check_run(run_id, name, status, conclusion, sha, output=None):
    return {"id": run_id, "name": name, "status": status, "conclusion": conclusion, "head_sha": sha, "app": {"id": 15368}, "output": output if output is not None else {}, "html_url": f"https://github.com/{OWNER}/{REPO}/actions/runs/47338473846/job/{run_id}"}


def _posts(requests_log, suffix):
    return [r for r in requests_log if r["method"] == "POST" and urllib.parse.urlparse(r["path"]).path.endswith(suffix)]


def _git(args, cwd):
    result = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return result.stdout.strip()


class TestRedCiReworkAndMergeMain(unittest.TestCase):
    def _run_review(self, *args, **kwargs):
        try:
            return review_job.run_review_job_for_pr(*args, **kwargs)
        except review_job.ReviewJobError as exc:
            self.fail(f"unexpected ReviewJobError({exc.code!r}, step={exc.step!r})")

    def test_red_ci_posts_rework_check_with_test_ids_excerpt_and_zero_broker_calls(self):
        state = {"head_sha": HEAD1, "check_runs_by_head": {HEAD1: [_check_run(777, "test-pg17", "completed", "failure", HEAD1, output={"title": "test-pg17 failed", "summary": "1 failure", "text": LOG_TEXT})]}, "annotations_by_check_id": {777: [{"path": "tests/test_explicit_only.py", "start_line": 42, "title": "AssertionError", "message": "ANNOTATION_MARKER_401"}]}}
        server, thread, url, requests_log = _start_server(state)
        try:
            result = self._run_review(OWNER, REPO, PR, read_token="fake-read-tok", review_app_token="fake-review-tok", sov_agent_token="fake-agent-tok", agent_url=url, api_base="https://api.github.com", opener=_LocalOpener(url))
        finally:
            _stop_server(server, thread)
        self.assertIs(result["ok"], False)
        self.assertEqual(result["verdict"], "REWORK")
        self.assertEqual(result["error_code"], "ci_not_green")
        self.assertNotEqual(result["error_code"], "opposite_family_required")
        self.assertEqual(result["step"], "ci_check")
        self.assertEqual(_posts(requests_log, "/v1/calls"), [])
        posts = _posts(requests_log, "/check-runs")
        self.assertEqual(len(posts), 1)
        body = posts[0]["json"]
        self.assertEqual(body["conclusion"], "failure")
        self.assertEqual(body["output"]["title"], "review/cross-family: REWORK")
        summary = body["output"]["summary"]
        self.assertIn("test-pg17", summary)
        self.assertIn(TEST_ID, summary)
        self.assertIn("AssertionError: 200 != 401", summary)
        self.assertNotIn("TAIL_SENTINEL_MUST_BE_TRUNCATED", summary)
        self.assertLessEqual(len(summary), 6500)
        self.assertIn("https://github.com/sovereignworks/sov-agent/actions/runs/47338473846/job/777", summary)
        self.assertEqual([r for r in requests_log if "/actions/jobs" in r["path"]], [])

    def test_red_ci_never_requests_actions_jobs_url(self):
        state = {"head_sha": HEAD1, "check_runs_by_head": {HEAD1: [_check_run(777, "test-pg17", "completed", "failure", HEAD1, output={"title": "test-pg17 failed", "summary": "check output detail"})]}, "annotations_by_check_id": {777: [{"path": "tests/test_explicit_only.py", "start_line": 42, "title": "test failure", "message": "ANNOTATION_MARKER_401"}]}}
        server, thread, url, requests_log = _start_server(state)
        try:
            result = self._run_review(OWNER, REPO, PR, read_token="fake-read-tok", review_app_token="fake-review-tok", sov_agent_token="fake-agent-tok", agent_url=url, api_base="https://api.github.com", opener=_LocalOpener(url))
        finally:
            _stop_server(server, thread)
        self.assertEqual([r for r in requests_log if "/actions/jobs" in r["path"]], [])
        self.assertTrue(any("/check-runs/777/annotations" in r["path"] for r in requests_log))
        self.assertEqual(_posts(requests_log, "/v1/calls"), [])
        posts = _posts(requests_log, "/check-runs")
        self.assertEqual(len(posts), 1)
        body = posts[0]["json"]
        self.assertEqual(body["output"]["title"], "review/cross-family: REWORK")
        summary = body["output"]["summary"]
        self.assertIn("test-pg17", summary)
        self.assertIn("https://github.com/sovereignworks/sov-agent/actions/runs/47338473846/job/777", summary)
        self.assertIn("check output detail", summary)
        self.assertIn("ANNOTATION_MARKER_401", summary)

    def test_pending_ci_posts_no_check_and_waits_with_zero_broker_calls(self):
        state = {"head_sha": HEAD1, "check_runs_by_head": {HEAD1: [_check_run(777, "test-pg17", "in_progress", None, HEAD1)]}}
        server, thread, url, requests_log = _start_server(state)
        try:
            result = self._run_review(OWNER, REPO, PR, read_token="fake-read-tok", review_app_token="fake-review-tok", sov_agent_token="fake-agent-tok", agent_url=url, api_base="https://api.github.com", opener=_LocalOpener(url))
        finally:
            _stop_server(server, thread)
        self.assertIs(result["ok"], True)
        self.assertEqual(result.get("action"), "wait")
        self.assertEqual(result.get("reason"), "ci_pending")
        self.assertEqual(result["verdict"], "PENDING")
        self.assertEqual(result["check_runs"], [])
        self.assertEqual(_posts(requests_log, "/check-runs"), [])
        self.assertEqual(_posts(requests_log, "/v1/calls"), [])

    def test_red_ci_then_green_ci_transitions_to_normal_review(self):
        state = {"head_sha": HEAD1, "check_runs_by_head": {HEAD1: [_check_run(777, "test-pg17", "completed", "failure", HEAD1)], HEAD2: [_check_run(778, "test-pg17", "completed", "success", HEAD2)]}}
        server, thread, url, requests_log = _start_server(state)
        try:
            red = self._run_review(OWNER, REPO, PR, read_token="fake-read-tok", review_app_token="fake-review-tok", sov_agent_token="fake-agent-tok", agent_url=url, api_base="https://api.github.com", opener=_LocalOpener(url))
            self.assertEqual(red["verdict"], "REWORK")
            self.assertEqual(red["error_code"], "ci_not_green")
            red_posts = _posts(requests_log, "/check-runs")
            self.assertEqual(len(red_posts), 1)
            self.assertEqual(red_posts[0]["json"]["head_sha"], HEAD1)
            self.assertEqual(red_posts[0]["json"]["output"]["title"], "review/cross-family: REWORK")
            self.assertEqual(_posts(requests_log, "/v1/calls"), [])
            del requests_log[:]
            state["head_sha"] = HEAD2
            green = self._run_review(OWNER, REPO, PR, read_token="fake-read-tok", review_app_token="fake-review-tok", sov_agent_token="fake-agent-tok", agent_url=url, api_base="https://api.github.com", opener=_LocalOpener(url))
        finally:
            _stop_server(server, thread)
        self.assertIs(green["ok"], True)
        self.assertEqual(green["verdict"], "GO")
        self.assertGreaterEqual(len(_posts(requests_log, "/v1/calls")), 1)
        posts = _posts(requests_log, "/check-runs")
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0]["json"]["head_sha"], HEAD2)
        self.assertEqual(posts[0]["json"]["conclusion"], "success")
        self.assertEqual(posts[0]["json"]["output"]["title"], "review/cross-family: APPROVE")

    def test_author_rework_consumes_ci_rework_check_merges_origin_main_and_detects_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mirror_root = root / "mirrors"
            mirror_root.mkdir()
            bare = mirror_root / "sov-agent.git"
            _git(["init", "--bare", "-b", "main", str(bare)], root)
            seed = root / "seed"
            _git(["clone", str(bare), str(seed)], root)
            _git(["config", "user.name", "Test"], seed)
            _git(["config", "user.email", "test@example.invalid"], seed)
            (seed / "README.md").write_text("seed\n", encoding="utf-8")
            _git(["add", "."], seed)
            _git(["commit", "-m", "seed"], seed)
            _git(["push", "origin", "main"], seed)
            _git(["checkout", "-b", "sovworks/85d0e8c8"], seed)
            (seed / "feature.txt").write_text("VALUE = 1\n# Sov-Author-Call-Id: " + AUTHOR_CALL_ID + "\n", encoding="utf-8")
            _git(["add", "."], seed)
            _git(["commit", "-m", "feature\n\nSov-Author-Call-Id: " + AUTHOR_CALL_ID], seed)
            _git(["push", "origin", "sovworks/85d0e8c8"], seed)
            branch_sha = _git(["rev-parse", "HEAD"], seed)
            _git(["checkout", "main"], seed)
            (seed / "main_fix.txt").write_text("MAIN_FIX = True\n", encoding="utf-8")
            _git(["add", "."], seed)
            _git(["commit", "-m", "main fix"], seed)
            _git(["push", "origin", "main"], seed)
            main_sha = _git(["rev-parse", "HEAD"], seed)
            state = {"head_sha": branch_sha, "check_runs_by_head": {}}
            server, thread, url, requests_log = _start_server(state)
            workspace_root = root / "workspaces"
            observed = {}
            try:
                def make_pr(sha):
                    return {"number": 49, "state": "open", "labels": [{"name": "sovworks-auto"}], "title": "explicit_only", "body": "Story-Id: 85d0e8c8f33b4dadba687b28ec70aa6b\nSov-Author-Call-Id: " + AUTHOR_CALL_ID, "head": {"ref": "sovworks/85d0e8c8", "sha": sha}}

                def make_check(sha):
                    return {"id": 888, "app": {"id": 6029924}, "name": "review/cross-family", "status": "completed", "conclusion": "failure", "head_sha": sha, "output": {"title": "review/cross-family: REWORK", "summary": "ci_not_green test_capacity_reports_explicit_only AssertionError: 200 != 401"}}

                pr_data = make_pr(branch_sha)
                ci_check = make_check(branch_sha)
                candidates = author_job.find_rework_candidates(OWNER, REPO, [pr_data], check_runs_by_sha={branch_sha: [ci_check]})
                self.assertTrue(candidates)
                self.assertIn(TEST_ID, str(candidates))

                def author_call(*args, **kwargs):
                    prompt = str(args) + str(kwargs)
                    ws = None
                    for candidate in workspace_root.rglob("feature.txt"):
                        if (candidate.parent / "main_fix.txt").is_file():
                            ws = candidate.parent
                    observed["prompt"] = prompt
                    observed["workspace"] = str(ws) if ws is not None else ""
                    observed["main_fix_exists"] = bool(ws is not None and (ws / "main_fix.txt").is_file())
                    return {"call_id": NEW_CALL_ID, "author_call_id": NEW_CALL_ID, "family": "openai", "author_family": "openai", "model_family": "openai", "files": {"feature.txt": "VALUE = 2\n"}}

                def runner(cmd, **kwargs):
                    run_kwargs = dict(kwargs)
                    run_kwargs.setdefault("capture_output", True)
                    run_kwargs.setdefault("text", True)
                    run_kwargs.setdefault("timeout", 120)
                    rewritten = [str(bare) if part in {f"https://github.com/{OWNER}/{REPO}.git", f"https://github.com/{OWNER}/{REPO}"} else part for part in cmd]
                    return subprocess.run(rewritten, **run_kwargs)

                result = author_job.run_rework_cycle(OWNER, REPO, PR, pr_data=pr_data, github_token="fake-agent-tok", agent_url=url, sov_agent_token="fake-agent-tok", mirror_root=str(mirror_root), workspace_root=str(workspace_root), author_call_fn=author_call, author_token_cmd=(sys.executable, "-c", "print('fake-author-tok')"), api_base=url, allowed_hosts={"127.0.0.1"}, check_runs=[ci_check], author_family="openai", runner=runner)
                self.assertTrue(result.get("ok"))
                self.assertIs(observed.get("main_fix_exists"), True)
                self.assertIn(TEST_ID, observed.get("prompt", ""))
                pushed_sha = _git([f"--git-dir={bare}", "rev-parse", "sovworks/85d0e8c8"], root)
                ancestor = subprocess.run(["git", f"--git-dir={bare}", "merge-base", "--is-ancestor", main_sha, "sovworks/85d0e8c8"], capture_output=True, text=True)
                self.assertEqual(ancestor.returncode, 0)
                merges_line = _git([f"--git-dir={bare}", "rev-list", "--merges", "--parents", "-n", "1", "sovworks/85d0e8c8"], root)
                merge_parts = merges_line.split()
                self.assertGreaterEqual(len(merge_parts), 3)
                self.assertEqual(set(merge_parts[1:3]), {branch_sha, main_sha})
                tree = _git([f"--git-dir={bare}", "ls-tree", "--name-only", "-r", "sovworks/85d0e8c8"], root)
                self.assertIn("main_fix.txt", tree)
                self.assertNotEqual(pushed_sha, branch_sha)
                conflict_seed = root / "conflict-seed"
                _git(["clone", str(bare), str(conflict_seed)], root)
                _git(["config", "user.name", "Test"], conflict_seed)
                _git(["config", "user.email", "test@example.invalid"], conflict_seed)
                _git(["checkout", "main"], conflict_seed)
                feature_main = conflict_seed / "feature.txt"
                feature_main.write_text("VALUE = 3\n", encoding="utf-8")
                _git(["add", "."], conflict_seed)
                _git(["commit", "-m", "conflicting main change"], conflict_seed)
                _git(["push", "origin", "main"], conflict_seed)
                pr_data2 = make_pr(pushed_sha)
                ci_check2 = make_check(pushed_sha)
                with self.assertRaises(author_job.AuthorJobError) as caught:
                    author_job.run_rework_cycle(OWNER, REPO, PR, pr_data=pr_data2, github_token="fake-agent-tok", agent_url=url, sov_agent_token="fake-agent-tok", mirror_root=str(mirror_root), workspace_root=str(root / "workspaces2"), author_call_fn=author_call, author_token_cmd=(sys.executable, "-c", "print('fake-author-tok')"), api_base=url, allowed_hosts={"127.0.0.1"}, check_runs=[ci_check2], author_family="openai", runner=runner)
                self.assertEqual(caught.exception.code, "rework_merge_conflict")
            finally:
                _stop_server(server, thread)


if __name__ == "__main__":
    unittest.main()
