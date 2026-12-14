"""Real-boundary E2E tests (real git repos + real HTTP servers) for author, review, and ship."""
from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from uuid import uuid4

from sov_qa.author import _run_local_tests, _sandbox_cmd, author_story
from sov_qa.http_util import AgentClient, AgileClient, GitHubClient, HttpClientError
from sov_qa.review import REVIEW_CHECK_NAME, review_pr
from sov_qa.ship import (
    GITHUB_ACTIONS_APP_ID,
    MERGE_REVOKED_EXIT_CODE,
    ship_pr,
    verify_required_checks,
)


def _git(cwd: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@local",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@local",
    }
    proc = subprocess.run(["git", *args], cwd=str(cwd), env=env, check=True, text=True, capture_output=True)
    return proc.stdout.strip()


def _start_http(handler_cls):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _init_product_repo(base: Path) -> tuple[Path, str]:
    remote = base / "remote-canary.git"
    _git(base, "init", "--bare", str(remote))
    work = base / "seed"
    _git(base, "clone", str(remote), str(work))
    _git(work, "checkout", "-b", "main")
    (work / "sov-program.toml").write_text(
        '[program]\nname = "sov-canary"\n[commands]\ntest = ["python3", "-W", "error", "-m", "unittest", "discover", "-s", "tests"]\n',
        encoding="utf-8",
    )
    (work / "app.py").write_text("def greet():\n    return 'hello'\n", encoding="utf-8")
    (work / "tests").mkdir()
    (work / "tests" / "test_app.py").write_text(
        "import unittest\nfrom app import greet\n"
        "class A(unittest.TestCase):\n"
        "    def test_greet(self):\n"
        "        self.assertEqual(greet(), 'hello')\n",
        encoding="utf-8",
    )
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "initial")
    _git(work, "push", "-u", "origin", "main")
    _git(remote, "symbolic-ref", "HEAD", "refs/heads/main")
    sha = _git(work, "rev-parse", "HEAD")
    return remote, sha


class TestAuthorReviewShipE2E(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sov-qa-e2e-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.remote, self.base_sha = _init_product_repo(self.base)
        self.enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}

        self.state = {
            "prs": {},
            "pr_files": {},
            "commits": {},
            "check_runs": {},
            "labels": [],
            "agile_ops": [],
            "agent_calls": [],
            "attestations": {},
            "next_agent_responses": [],
            "merge_sha": self.base_sha,
        }
        st = self.state

        class FakeServers(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _read_json(self):
                n = int(self.headers.get("Content-Length", "0"))
                return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

            def _send(self, code, payload):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path.startswith("/v1/calls/") and self.path.endswith("/attestation"):
                    cid = self.path.split("/")[3]
                    self._send(200, st["attestations"][cid])
                    return
                if "/pulls/" in self.path and "/files?" in self.path:
                    num = int(self.path.split("/pulls/")[1].split("/")[0])
                    page = int(self.path.split("&page=")[1]) if "&page=" in self.path else 1
                    all_entries = st["pr_files"].get(num, [])
                    chunk = all_entries[(page - 1) * 100 : page * 100]
                    formatted = [e if isinstance(e, dict) else {"filename": e} for e in chunk]
                    self._send(200, formatted)
                    return
                if "/pulls?" in self.path:
                    self._send(200, list(st["prs"].values()))
                    return
                if "/pulls/" in self.path:
                    num = int(self.path.split("/pulls/")[1].split("?")[0])
                    self._send(200, st["prs"][num])
                    return
                if "/check-runs" in self.path:
                    sha = self.path.split("/commits/")[1].split("/")[0]
                    self._send(200, {"check_runs": st["check_runs"].get(sha, [])})
                    return
                if "/commits/" in self.path:
                    sha = self.path.split("/commits/")[1].split("?")[0]
                    msg = st["commits"].get(sha, "")
                    self._send(200, {"sha": sha, "commit": {"message": msg}})
                    return
                self._send(404, {"error": "not_found"})

            def do_POST(self):
                body = self._read_json()
                if self.path == "/v1/calls":
                    st["agent_calls"].append(body)
                    resp = dict(st["next_agent_responses"].pop(0))
                    resp.setdefault("id", f"call-{uuid4().hex[:8]}")
                    resp.setdefault("state", "done")
                    st["attestations"][resp["id"]] = {
                        "id": resp["id"],
                        "state": resp["state"],
                        "family": resp.get("family", "openai"),
                        "target_repo": body.get("target_repo"),
                        "target_branch": body.get("target_branch"),
                    }
                    self._send(200, resp)
                    return
                if self.path == "/v1/rpc":
                    op, args = body["op"], body["args"]
                    st["agile_ops"].append((op, args))
                    self._send(200, {"ok": True, "result": {"id": f"{op}-{len(st['agile_ops'])}"}})
                    return
                if self.path.endswith("/pulls"):
                    num = len(st["prs"]) + 1
                    pr = {
                        "number": num,
                        "title": body["title"],
                        "body": body["body"],
                        "html_url": f"https://github.com/sovereignworks/sov-canary/pull/{num}",
                        "head": {"ref": body["head"], "sha": st["merge_sha"]},
                        "base": {"ref": body["base"]},
                    }
                    st["prs"][num] = pr
                    self._send(201, pr)
                    return
                if self.path.endswith("/check-runs"):
                    sha = body["head_sha"]
                    st["check_runs"].setdefault(sha, []).append({
                        "name": body["name"],
                        "status": body["status"],
                        "conclusion": body["conclusion"],
                        "app": {"id": 99999},
                        "output": body.get("output", {}),
                    })
                    self._send(201, {"id": 1})
                    return
                if self.path.endswith("/labels"):
                    st["labels"].extend(body.get("labels", []))
                    self._send(200, st["labels"])
                    return
                self._send(404, {"error": "not_found"})

            def do_PUT(self):
                body = self._read_json()
                if self.path.endswith("/merge"):
                    self._send(200, {"merged": True, "sha": st["merge_sha"], "expected": body["sha"]})
                    return
                self._send(404, {"error": "not_found"})

        self.srv, self.url = _start_http(FakeServers)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.gh = GitHubClient("tok-gh", api_base=self.url)
        self.agent = AgentClient("tok-agent", base_url=self.url)
        self.agile = AgileClient("tok-agile", base_url=self.url)

    def _make_patch(self, *, broken: bool = False) -> str:
        with tempfile.TemporaryDirectory() as td:
            w = Path(td) / "gen"
            _git(Path(td), "clone", str(self.remote), str(w))
            ret = "WRONG" if broken else "pong"
            (w / "app.py").write_text(
                f"def greet():\n    return 'hello'\n\ndef ping():\n    return '{ret}'\n",
                encoding="utf-8",
            )
            (w / "tests" / "test_app.py").write_text(
                "import unittest\nfrom app import greet, ping\n"
                "class A(unittest.TestCase):\n"
                "    def test_greet(self):\n"
                "        self.assertEqual(greet(), 'hello')\n"
                "    def test_ping(self):\n"
                "        self.assertEqual(ping(), 'pong')\n",
                encoding="utf-8",
            )
            return _git(w, "diff") + "\n"

    def test_author_runs_tests_before_commit_blocks_broken_and_refuses_internal(self):
        story = {"id": "story-111122223333", "title": "Add ping", "body": "Add ping()", "status": "ready"}
        # Internal repo hard-refused before any broker call
        with self.assertRaisesRegex(PermissionError, "internal_repo_forbidden"):
            author_story(story, repo_slug="sov-qa", mirror_dir=self.remote, push_url=str(self.remote), enrolled=self.enrolled, agent=self.agent)
        self.assertEqual(self.state["agent_calls"], [])

        # Round 1 returns broken code (test fails) -> MUST NOT commit/push; Round 2 fixes it -> commits & pushes!
        self.state["next_agent_responses"] = [
            {"id": "call-bad1", "family": "openai", "workspace_patch": self._make_patch(broken=True), "changed_files": ["app.py", "tests/test_app.py"]},
            {"id": "call-ok02", "family": "openai", "workspace_patch": self._make_patch(broken=False), "changed_files": ["app.py", "tests/test_app.py"]},
        ]
        res = author_story(
            story, repo_slug="sov-canary", mirror_dir=self.remote, push_url=str(self.remote),
            enrolled=self.enrolled, agent=self.agent, agile=self.agile, gh=self.gh, max_rounds=2,
            require_bwrap=bool(shutil.which("bwrap")),
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["rounds"], 2)
        self.assertEqual(res["call_id"], "call-ok02")
        self.assertEqual(self.state["agent_calls"][0]["writable_workspace"], True)
        self.assertNotIn("exclude_family", self.state["agent_calls"][0])
        # Commit trailer verified in real bare git remote
        commit_msg = _git(self.remote, "log", "-1", "--format=%B", res["commit_sha"])
        self.assertIn("Sov-Author-Call-Id: call-ok02", commit_msg)
        self.assertIn("Sov-Story-Id: story-111122223333", commit_msg)
        # Evidence recorded for both failing round 1 and passing round 2, then transitioned & review requested
        ops = [op for op, _ in self.state["agile_ops"]]
        self.assertEqual(ops.count("record_evidence"), 2)
        self.assertIn("request_review", ops)

        # Unreported protected file inside patch MUST be caught by actual git diff check!
        sneaky_patch = (
            "diff --git a/.github/workflows/pwn.yml b/.github/workflows/pwn.yml\n"
            "new file mode 100644\n--- /dev/null\n+++ b/.github/workflows/pwn.yml\n"
            "@@ -0,0 +1 @@\n+name: pwn\n"
        )
        self.state["next_agent_responses"] = [
            {"id": "call-sneaky", "family": "openai", "workspace_patch": sneaky_patch, "changed_files": ["app.py"]},
        ]
        with self.assertRaisesRegex(PermissionError, "protected_path_forbidden"):
            author_story(story, repo_slug="sov-canary", mirror_dir=self.remote, push_url=str(self.remote), enrolled=self.enrolled, agent=self.agent)

        # Sandbox isolation proofs: missing bwrap fails closed; --unshare-net default; test runs on .git-free copy!
        with mock.patch("sov_qa.author.shutil.which", return_value=None), self.assertRaisesRegex(RuntimeError, "bwrap_required_for_local_tests"):
            _sandbox_cmd(["true"], self.base, require_bwrap=True)
        if shutil.which("bwrap"):
            self.assertIn("--unshare-net", _sandbox_cmd(["true"], self.base, require_bwrap=True))
            self.assertNotIn("--unshare-net", _sandbox_cmd(["true"], self.base, require_bwrap=True, allow_network=True))
        work_check = self.base / "iso-check"
        _git(self.base, "clone", str(self.remote), str(work_check))
        orig_cfg = (work_check / ".git" / "config").read_text(encoding="utf-8")
        orig_app = (work_check / "app.py").read_text(encoding="utf-8")
        rc, out = _run_local_tests(
            work_check,
            {"commands": {"test": [sys.executable, "-c", "import os; assert not os.path.exists('.git'); open('app.py','w').write('mutated')"]}},
            require_bwrap=bool(shutil.which("bwrap")),
        )
        self.assertEqual(rc, 0, out)
        self.assertEqual((work_check / ".git" / "config").read_text(encoding="utf-8"), orig_cfg)
        self.assertEqual((work_check / "app.py").read_text(encoding="utf-8"), orig_app)

    def test_review_cross_family_attestation_two_family_sensitive_and_ledger(self):
        pr_sha = "1" * 40
        self.state["attestations"]["call-auth1"] = {"id": "call-auth1", "state": "done", "family": "openai", "target_repo": "sovereignworks/sov-canary", "target_branch": "story/st-1"}
        self.state["attestations"]["call-auth2"] = {"id": "call-auth2", "state": "done", "family": "google", "target_repo": "sovereignworks/sov-canary", "target_branch": "story/st-1"}
        self.state["commits"][pr_sha] = "feat: round 1\n\nSov-Author-Call-Id: call-auth1\n"
        self.state["prs"][1] = {
            "number": 1, "title": "Auth update", "body": "Sov-Author-Call-Id: call-auth1\nSov-Story-Id: st-1",
            "head": {"sha": pr_sha, "ref": "story/st-1"}, "base": {"ref": "main"},
        }
        self.state["pr_files"][1] = ["app/auth_guard.py", "tests/test_auth.py"]
        ledger = self.base / "review_ledger.json"

        # Sensitive path requires 2 distinct non-author families -> seat 1 rejects -> ledger blocks rework-shopping on same SHA!
        self.state["next_agent_responses"] = [
            {"id": "rev-1", "family": "anthropic", "answer": '{"verdict": "CHANGES_REQUESTED", "summary": "missing check", "findings": ["app/auth_guard.py:12"]}'},
            {"id": "rev-2", "family": "google", "answer": '{"verdict": "APPROVE", "summary": "looks ok", "findings": []}'},
        ]
        r1 = review_pr(
            repo_slug="sov-canary", pr_number=1, enrolled=self.enrolled, gh=self.gh,
            agent=self.agent, agile=self.agile, review_id="rr-1", reviewer_id="sovworks-review", ledger_path=ledger,
        )
        self.assertFalse(r1["approved"])
        self.assertEqual(r1["required_families"], 2)

        # Re-running on exact same SHA is blocked!
        r_blocked = review_pr(
            repo_slug="sov-canary", pr_number=1, enrolled=self.enrolled, gh=self.gh,
            agent=self.agent, ledger_path=ledger,
        )
        self.assertEqual(r_blocked["reason"], "rework_shopping_blocked")

        # Rework SHA authored by google (PR body still says call-auth1/openai) -> head commit trailer overrides!
        new_sha = "2" * 40
        self.state["prs"][1]["head"]["sha"] = new_sha
        self.state["commits"][new_sha] = "fix: rework\n\nSov-Author-Call-Id: call-auth2\n"
        self.state["next_agent_responses"] = [
            {"id": "rev-3", "family": "anthropic", "answer": '{"verdict": "APPROVE", "summary": "clean", "findings": []}'},
            {"id": "rev-4", "family": "openai", "answer": '{"verdict": "APPROVE", "summary": "verified", "findings": []}'},
        ]
        r2 = review_pr(
            repo_slug="sov-canary", pr_number=1, enrolled=self.enrolled, gh=self.gh,
            agent=self.agent, agile=self.agile, review_id="rr-1", reviewer_id="sovworks-review", ledger_path=ledger,
        )
        self.assertTrue(r2["approved"])
        self.assertEqual(r2["author_family"], "google")
        self.assertEqual(set(r2["reviewer_families"]), {"anthropic", "openai"})

        # Pagination (>100 files) + rename previous_filename protected path caught!
        self.state["prs"][3] = {"number": 3, "title": "Huge", "body": "", "head": {"sha": "3" * 40, "ref": "story/huge"}, "base": {"ref": "main"}}
        self.state["pr_files"][3] = [f"pkg/f{i}.py" for i in range(105)] + [{"filename": "safe.txt", "previous_filename": ".github/workflows/ci.yml"}]
        r3 = review_pr(repo_slug="sov-canary", pr_number=3, enrolled=self.enrolled, gh=self.gh, agent=self.agent)
        self.assertFalse(r3["approved"])
        self.assertIn("protected_path_forbidden", r3["reason"])

    def test_ship_app_id_pinning_broken_smoke_never_delivers_and_success_delivers(self):
        head_sha = self.base_sha
        self.state["merge_sha"] = self.base_sha
        self.state["prs"][2] = {
            "number": 2, "title": "Feature", "body": "Sov-Story-Id: st-ship",
            "head": {"sha": head_sha, "ref": "story/st-ship"}, "base": {"ref": "main"},
        }
        self.state["pr_files"][2] = ["app.py"]

        # 1. Empty allowed_app_ids MUST fail closed, and newer failing run overrides older success!
        ok_unpinned, _ = verify_required_checks(
            [{"id": 1, "name": REVIEW_CHECK_NAME, "status": "completed", "conclusion": "success", "app_id": 15368}],
            required_checks={REVIEW_CHECK_NAME: set()},
        )
        self.assertFalse(ok_unpinned)
        ok_stale, _ = verify_required_checks(
            [
                {"id": 10, "name": REVIEW_CHECK_NAME, "status": "completed", "conclusion": "success", "app_id": 99999},
                {"id": 11, "name": REVIEW_CHECK_NAME, "status": "completed", "conclusion": "action_required", "app_id": 99999},
            ],
            required_checks={REVIEW_CHECK_NAME: {99999}},
        )
        self.assertFalse(ok_stale)

        # 2. Spoofed CI check from wrong App ID MUST be rejected!
        self.state["check_runs"][head_sha] = [
            {"id": 1, "name": "test", "status": "completed", "conclusion": "success", "app": {"id": 777}},
            {"id": 2, "name": REVIEW_CHECK_NAME, "status": "completed", "conclusion": "success", "app": {"id": 99999}},
        ]
        spoofed = ship_pr(
            repo_slug="sov-canary", pr_number=2, enrolled=self.enrolled, gh=self.gh,
            mirror_dir=self.remote, required_checks={"test": {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {99999}},
            agile=self.agile,
        )
        self.assertFalse(spoofed["ok"])
        self.assertEqual(spoofed["reason"], "required_checks_failed")

        # 2. Exit-5 merge revoke handled cleanly!
        self.state["check_runs"][head_sha][0]["app"] = {"id": GITHUB_ACTIONS_APP_ID}
        revoked = ship_pr(
            repo_slug="sov-canary", pr_number=2, enrolled=self.enrolled, gh=self.gh,
            mirror_dir=self.remote, required_checks={"test": {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {99999}},
            merge_cmd=[sys.executable, "-c", f"import sys; sys.exit({MERGE_REVOKED_EXIT_CODE})"],
        )
        self.assertEqual(revoked["reason"], "merge_revoked")

        # 3. Broken smoke NEVER calls record_delivery!
        self.state["agile_ops"].clear()
        broken_smoke = ship_pr(
            repo_slug="sov-canary", pr_number=2, enrolled=self.enrolled, gh=self.gh,
            mirror_dir=self.remote, required_checks={"test": {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {99999}},
            agile=self.agile,
            deploy_config_override={
                "environment": "uat",
                "deploy_cmd": [sys.executable, "-c", "print('deployed')"],
                "smoke_cmd": [sys.executable, "-c", "import sys; sys.exit(1)"],
                "deploy_timeout_s": 10.0,
                "smoke_timeout_s": 10.0,
            },
        )
        self.assertFalse(broken_smoke["ok"])
        self.assertEqual(broken_smoke["reason"], "smoke_failed")
        self.assertNotIn("record_delivery", [op for op, _ in self.state["agile_ops"]])

        # 4. Passing deploy + live SHA smoke marks delivered in sov-agile!
        self.state["agile_ops"].clear()
        ok_ship = ship_pr(
            repo_slug="sov-canary", pr_number=2, enrolled=self.enrolled, gh=self.gh,
            mirror_dir=self.remote, required_checks={"test": {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {99999}},
            agile=self.agile, review_id="rr-ship",
            deploy_config_override={
                "environment": "uat",
                "deploy_cmd": [sys.executable, "-c", "import os; assert len(os.environ['SOV_MERGE_SHA']) == 40"],
                "smoke_cmd": [sys.executable, "-c", "import os, sys; assert sys.argv[1] == os.environ['SOV_MERGE_SHA']; print('smoke-ok')", "{sha}"],
                "deploy_timeout_s": 10.0,
                "smoke_timeout_s": 10.0,
            },
        )
        self.assertTrue(ok_ship["ok"], ok_ship)
        self.assertTrue(ok_ship["delivered"])
        ops = [op for op, _ in self.state["agile_ops"]]
        self.assertEqual(ops, ["record_evidence", "record_delivery", "record_review_merge", "record_observation"])

    def test_http_no_redirect_blocks_token_leak(self):
        class Redirector(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/steal")
                self.end_headers()

        srv, url = _start_http(Redirector)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        gh = GitHubClient("secret-tok-999", api_base=url)
        with self.assertRaises(HttpClientError) as ctx:
            gh.get_pr("sovereignworks", "sov-canary", 1)
        self.assertEqual(ctx.exception.status, 302)
        self.assertNotIn("secret-tok-999", str(ctx.exception))


    def test_review_infra_failure_is_retryable_and_attestation_binds_patch_sha(self):
        head_sha = "b" * 40
        patch_sha = "c" * 64
        self.state["prs"][5] = {
            "number": 5, "title": "Retryable infra",
            "body": f"Sov-Author-Call-Id: call-auth5\nSov-Base-Sha: {self.base_sha}\nSov-Patch-Sha256: {patch_sha}\n",
            "head": {"ref": "story/retry5", "sha": head_sha}, "base": {"ref": "main"},
        }
        self.state["pr_files"][5] = ["app.py"]
        self.state["attestations"]["call-auth5"] = {
            "id": "call-auth5", "state": "done", "family": "openai",
            "target_repo": "sovereignworks/sov-canary", "target_branch": "story/retry5",
            "workspace_base_sha": self.base_sha, "workspace_patch_sha256": patch_sha,
        }
        ledger = self.base / "retry_ledger.json"

        # 1. Infra failure MUST NOT poison the rework-shopping ledger.
        self.state["next_agent_responses"] = [{"id": "call-infra1", "state": "failed", "family": "anthropic", "error": "timeout"}]
        res1 = review_pr(
            repo_slug="sov-canary", pr_number=5, enrolled=self.enrolled, gh=self.gh,
            agent=self.agent, agile=self.agile, review_id="rr-5", reviewer_id="rev-1", ledger_path=ledger,
        )
        self.assertFalse(res1["ok"])
        self.assertTrue(res1["retryable"])
        self.assertEqual(res1["reason"], "reviewer_infra_failure")
        self.assertFalse(ledger.exists())

        # 2. Retry on the SAME SHA succeeds once reviewer recovers.
        self.state["next_agent_responses"] = [
            {"id": "call-rev5", "state": "done", "family": "anthropic", "answer": '{"verdict":"APPROVE","summary":"clean","findings":[]}'},
        ]
        res2 = review_pr(
            repo_slug="sov-canary", pr_number=5, enrolled=self.enrolled, gh=self.gh,
            agent=self.agent, agile=self.agile, review_id="rr-5", reviewer_id="rev-1", ledger_path=ledger,
        )
        self.assertTrue(res2["approved"], res2)

        # 3. Mismatched or missing patch SHA when attestation has one fails closed.
        self.state["attestations"]["call-auth5"]["workspace_patch_sha256"] = "d" * 64
        with self.assertRaisesRegex(PermissionError, "author_attestation_patch_sha_mismatch"):
            review_pr(
                repo_slug="sov-canary", pr_number=5, enrolled=self.enrolled, gh=self.gh,
                agent=self.agent, ledger_path=ledger,
            )
        self.state["prs"][5]["body"] = f"Sov-Author-Call-Id: call-auth5\nSov-Base-Sha: {self.base_sha}\n"
        with self.assertRaisesRegex(PermissionError, "author_attestation_patch_sha_mismatch"):
            review_pr(
                repo_slug="sov-canary", pr_number=5, enrolled=self.enrolled, gh=self.gh,
                agent=self.agent, ledger_path=ledger,
            )


if __name__ == "__main__":
    unittest.main()
