"""Real-boundary tests for sanctioned direct PR review (sov_qa.review_direct)."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sov_qa.http_util import AgentClient, GitHubClient
from sov_qa.review_direct import load_direct_review_repos, review_direct_pr

SHA_A = "a" * 40
SHA_B = "b" * 40


class _FakeServers:
    def __init__(self, *, pr_files: list[dict], agent_answers: list[dict], head_sha: str = SHA_A):
        self.pr_files = pr_files
        self.agent_answers = list(agent_answers)
        self.head_sha = head_sha
        self.agent_requests: list[dict] = []
        self.check_runs: list[dict] = []
        self._idx = 0

        parent = self

        class GhHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _send(self, code: int, body: object) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path.endswith("/pulls/42"):
                    self._send(200, {"number": 42, "title": "Direct PR", "body": "Test body", "head": {"sha": parent.head_sha}})
                elif "/pulls/42/files" in self.path:
                    self._send(200, parent.pr_files)
                elif "/compare/" in self.path:
                    self._send(200, {"files": parent.pr_files})
                else:
                    self._send(404, {"error": self.path})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if self.path.endswith("/check-runs"):
                    parent.check_runs.append(body)
                    self._send(201, {"id": 1, **body})
                else:
                    self._send(404, {"error": self.path})

        class AgentHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _send(self, code: int, body: object) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                parent.agent_requests.append(body)
                ans = parent.agent_answers[min(parent._idx, len(parent.agent_answers) - 1)]
                parent._idx += 1
                self._send(200, {"id": f"call_{parent._idx}", "state": "done", **ans})

        self.gh_srv = ThreadingHTTPServer(("127.0.0.1", 0), GhHandler)
        self.ag_srv = ThreadingHTTPServer(("127.0.0.1", 0), AgentHandler)
        self.t1 = threading.Thread(target=self.gh_srv.serve_forever, daemon=True)
        self.t2 = threading.Thread(target=self.ag_srv.serve_forever, daemon=True)
        self.t1.start()
        self.t2.start()

    @property
    def gh_client(self) -> GitHubClient:
        return GitHubClient("gh-test-tok", api_base=f"http://127.0.0.1:{self.gh_srv.server_address[1]}")

    @property
    def agent_client(self) -> AgentClient:
        return AgentClient("ag-test-tok", base_url=f"http://127.0.0.1:{self.ag_srv.server_address[1]}")

    def close(self) -> None:
        self.gh_srv.shutdown()
        self.gh_srv.server_close()
        self.ag_srv.shutdown()
        self.ag_srv.server_close()
        self.t1.join(timeout=3)
        self.t2.join(timeout=3)


class TestDirectReview(unittest.TestCase):
    def _write_enrolled(self, tmp: Path) -> dict:
        cfg = tmp / "enrolled.json"
        cfg.write_text(json.dumps({
            "owner": "sovereignworks",
            "external_product_repos": ["the-infinite-codex"],
            "council_readonly_repos": ["sov-agent", "sov-qa"],
            "direct_review_repos": ["sov-expert", "sov-pub-kit"],
        }), encoding="utf-8")
        return load_direct_review_repos(cfg)

    def test_direct_review_approves_and_stamps_check_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            enrolled = self._write_enrolled(Path(td))
            srv = _FakeServers(
                pr_files=[{"filename": "sov_agent_lite/router.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1"}],
                agent_answers=[{"family": "anthropic", "answer": json.dumps({"verdict": "APPROVE", "summary": "LGTM", "findings": []})}],
            )
            try:
                res = review_direct_pr(
                    repo_slug="sovereignworks/sov-agent",
                    pr_number=42,
                    enrolled=enrolled,
                    gh=srv.gh_client,
                    agent=srv.agent_client,
                    author_family="google",
                    ledger_path=Path(td) / "ledger.json",
                    mirror_root=Path(td) / "no-mirrors",
                )
                self.assertTrue(res["approved"])
                self.assertEqual(res["reviewer_families"], ["anthropic"])
                self.assertEqual(srv.agent_requests[0]["exclude_family"], "google")
                self.assertEqual(srv.agent_requests[0]["select"], {"alias": "review_standard"})
                self.assertFalse(srv.agent_requests[0]["writable_workspace"])
                self.assertEqual(len(srv.check_runs), 1)
                self.assertEqual(srv.check_runs[0]["name"], "sov-qa/review")
                self.assertEqual(srv.check_runs[0]["conclusion"], "success")
            finally:
                srv.close()

    def test_sensitive_path_escalates_to_security_alias_and_two_families(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            enrolled = self._write_enrolled(Path(td))
            srv = _FakeServers(
                pr_files=[{"filename": "codex_app/api/auth.py", "status": "modified", "patch": "@@ -1 +1 @@\n+ok = True"}],
                agent_answers=[
                    {"family": "anthropic", "answer": json.dumps({"verdict": "APPROVE", "summary": "Auth ok", "findings": []})},
                    {"family": "openai", "answer": json.dumps({"verdict": "APPROVE", "summary": "Auth ok 2", "findings": []})},
                ],
            )
            try:
                res = review_direct_pr(
                    repo_slug="sovereignworks/the-infinite-codex",
                    pr_number=42,
                    enrolled=enrolled,
                    gh=srv.gh_client,
                    agent=srv.agent_client,
                    author_family="google",
                    ledger_path=Path(td) / "ledger.json",
                    mirror_root=Path(td) / "no-mirrors",
                )
                self.assertTrue(res["approved"])
                self.assertEqual(res["required_families"], 2)
                self.assertEqual(srv.agent_requests[0]["select"], {"alias": "review_security"})
                self.assertEqual(srv.agent_requests[1]["select"], {"family": "openai", "review_tier": "top"})
            finally:
                srv.close()

    def test_rework_shopping_blocked_and_same_family_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            enrolled = self._write_enrolled(Path(td))
            ledger = Path(td) / "ledger.json"
            srv = _FakeServers(
                pr_files=[{"filename": "sov_expert/acp.py", "status": "modified", "patch": "@@ -10,2 +10,2 @@\n+a = 1"}],
                agent_answers=[{"family": "google", "answer": json.dumps({"verdict": "APPROVE", "summary": "Self", "findings": []})}],
            )
            try:
                r1 = review_direct_pr(
                    repo_slug="sovereignworks/sov-expert", pr_number=42, enrolled=enrolled,
                    gh=srv.gh_client, agent=srv.agent_client, author_family="google",
                    ledger_path=ledger, mirror_root=Path(td) / "no-mirrors",
                )
                self.assertFalse(r1["approved"])
                self.assertEqual(srv.check_runs[0]["conclusion"], "action_required")

                r2 = review_direct_pr(
                    repo_slug="sovereignworks/sov-expert", pr_number=42, enrolled=enrolled,
                    gh=srv.gh_client, agent=srv.agent_client, author_family="google",
                    ledger_path=ledger, mirror_root=Path(td) / "no-mirrors",
                )
                self.assertEqual(r2["reason"], "rework_shopping_blocked")
            finally:
                srv.close()

    def test_unenrolled_repo_and_bad_author_family_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            enrolled = self._write_enrolled(Path(td))
            gh = GitHubClient("tok", api_base="http://127.0.0.1:9")
            ag = AgentClient("tok", base_url="http://127.0.0.1:9")
            with self.assertRaises(PermissionError):
                review_direct_pr(repo_slug="sovereignworks/random-repo", pr_number=1, enrolled=enrolled, gh=gh, agent=ag)
            with self.assertRaises(PermissionError):
                review_direct_pr(repo_slug="evil-org/sov-agent", pr_number=1, enrolled=enrolled, gh=gh, agent=ag)
            with self.assertRaises(ValueError):
                review_direct_pr(
                    repo_slug="sovereignworks/sov-agent", pr_number=1, enrolled=enrolled,
                    gh=gh, agent=ag, author_family="unknown_family",
                )


if __name__ == "__main__":
    unittest.main()
