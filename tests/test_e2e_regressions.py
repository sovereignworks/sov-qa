"""Regression tests for bugs found during live E2E runs (oracle schema, audit re-lint, post-ship resume)."""
from __future__ import annotations

import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from sov_qa.http_util import AgentClient, AgileClient, GitHubClient
from sov_qa.loop import run_active_sprint
from sov_qa.oracle import parse_oracle_json, replay_qa_plan
from sov_qa.plan import run_plan_stage


def _serve(handler_cls):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class TestE2ERegressions(unittest.TestCase):
    def test_oracle_normalization_audit_relint_and_delivered_resume(self):
        raw = json.dumps({
            "passed": True,
            "summary": "ok",
            "qa_plan": {"checks": [
                {"name": "bad_plural", "method": "GET", "paths": ["/ping", "/health"], "expect_status": 200},
                {"name": "alias_vals", "method": "GET", "path": "/ping", "expect_status": 200, "expect_json_values": {"pong": True}},
                {"name": "alias_json", "method": "GET", "path": "/health", "expect_status": 200, "expect_json": {"ok": True}},
            ]},
            "defects": [],
        })
        parsed = parse_oracle_json(raw)
        self.assertEqual([c["name"] for c in parsed["qa_plan"]["checks"]], ["bad_plural", "alias_vals", "alias_json"])
        self.assertEqual(parsed["qa_plan"]["checks"][1]["expect_json_subset"], {"pong": True})
        self.assertEqual(parsed["qa_plan"]["checks"][2]["expect_json_subset"], {"ok": True})
        self.assertFalse(parse_oracle_json('{"passed": "false", "summary": "x", "qa_plan": {"checks": []}, "defects": []}')["passed"])
        rep_missing = replay_qa_plan(parsed["qa_plan"], "http://127.0.0.1:1")
        self.assertFalse(rep_missing["ok"])
        self.assertEqual(rep_missing["results"][0]["error"], "missing_path")

        state = {"lint_calls": 0, "transitions": [], "stale_rework": False}

        class AgileHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0")) or 0) or b"{}")
                op = req.get("op")
                if op == "query_backlog":
                    res = [{"id": "s1", "title": "T1", "status": "backlog"}]
                elif op == "lint_story":
                    state["lint_calls"] += 1
                    res = {"ok": state["lint_calls"] >= 2, "findings": [] if state["lint_calls"] >= 2 else ["missing_goal"]}
                elif op == "list_sprints":
                    res = [{"id": "sp1", "status": "active"}]
                elif op == "list_sprint_stories":
                    res = [{"id": "s1", "title": "T1", "status": "in_review"}]
                elif op == "story_history":
                    revs = [{"id": "r1", "status": "merged", "target_sha": "a" * 40, "merge_sha": "a" * 40, "author_family": "openai"}]
                    if state["stale_rework"]:
                        revs.append({"id": "r2", "status": "changes_requested", "target_sha": "b" * 40, "merge_sha": None, "author_family": "openai"})
                    res = {
                        "story": {"id": "s1", "status": "in_review"},
                        "deliveries": [{"id": "d1", "repo": "sovereignworks/sov-canary", "commit_sha": "a" * 40, "status": "verified"}],
                        "reviews": revs,
                    }
                elif op == "transition_story":
                    state["transitions"].append("verified")
                    res = {"id": "s1", "status": "verified"}
                elif op == "record_evidence":
                    res = {"id": "ev1"}
                else:
                    res = {"ok": True}
                body = json.dumps({"ok": True, "result": res}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class AgentHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")) or 0)
                ans = json.dumps({"passed": True, "summary": "ok", "qa_plan": {"checks": []}, "defects": []})
                body = json.dumps({"id": "a" * 32, "state": "done", "family": "anthropic", "lane_key": "claude/s/opus", "answer": ans}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        ag_srv, ag_url = _serve(AgileHandler)
        self.addCleanup(ag_srv.server_close)
        self.addCleanup(ag_srv.shutdown)
        an_srv, an_url = _serve(AgentHandler)
        self.addCleanup(an_srv.server_close)
        self.addCleanup(an_srv.shutdown)

        enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
        agile = AgileClient("t", base_url=ag_url)
        agent = AgentClient("t", base_url=an_url)
        audit = run_plan_stage("audit", program_code="P1", repo_slug="sov-canary", enrolled=enrolled, agent=agent, agile=agile)
        self.assertTrue(audit["ok"], audit)
        self.assertEqual(audit["lint_failures"], [])

        # Empty qa_plan with plan_out must fail closed (not skip freeze).
        from sov_qa.oracle import run_oracle

        with tempfile.TemporaryDirectory() as td:
            o_res = run_oracle(
                repo_slug="sov-canary", uat_url="http://127.0.0.1:1", enrolled=enrolled,
                agent=agent, agile=agile, story_id="s1", plan_out=Path(td) / "plan.json",
            )
            self.assertFalse(o_res["passed"], o_res)

            # Stale merged delivery followed by newer changes_requested review must NOT skip authoring.
            state["stale_rework"] = True
            from sov_qa.loop import _already_delivered

            self.assertIsNone(_already_delivered(agile, "s1", "sovereignworks/sov-canary"))
            state["stale_rework"] = False

            marker = Path(td) / "synced"
            res = run_active_sprint(
                program_code="P1", repo_slug="sov-canary", mirror_dir=td, push_url="https://example.invalid/x.git",
                enrolled=enrolled, agent=agent, agile=agile, gh_builder=GitHubClient("t"), gh_reviewer=GitHubClient("t"),
                review_app_id=6105695, mirror_sync_cmd=["touch", str(marker)], uat_url=None,
            )
            self.assertTrue(res["ok"], res)
            self.assertTrue(marker.is_file())
            self.assertEqual(state["transitions"], ["verified"])
            self.assertEqual(res["processed"][0]["delivery_id"], "d1")

    def test_ship_merge_queue_explicit_auto_fallback_and_closed_fail(self):
        from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr

        head_sha = "1" * 40
        merge_sha = "2" * 40
        mq = {"enqueued": 0, "dequeued": 0, "polls": 0, "close_unmerged": False, "mutate_head": False, "never_merge": False}

        class GhHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.endswith("/pulls/7"):
                    mq["polls"] += 1
                    merged = (not mq["close_unmerged"]) and (not mq["never_merge"]) and mq["polls"] >= 2
                    state = "closed" if (merged or mq["close_unmerged"]) else "open"
                    cur_head = ("3" * 40) if (mq["mutate_head"] and mq["polls"] >= 2) else head_sha
                    body = json.dumps({
                        "number": 7, "node_id": "PR_kwDO123", "state": state,
                        "merged": merged, "merge_commit_sha": merge_sha if merged else None,
                        "head": {"sha": cur_head}, "body": "",
                    }).encode()
                elif self.path.endswith("/pulls/7/files?per_page=100&page=1"):
                    body = json.dumps([{"filename": "sov_canary/server.py"}]).encode()
                elif "/check-runs" in self.path:
                    body = json.dumps({"check_runs": [
                        {"id": 1, "name": "test", "status": "completed", "conclusion": "success", "app": {"id": GITHUB_ACTIONS_APP_ID}},
                        {"id": 2, "name": "sov-qa/review", "status": "completed", "conclusion": "success", "app": {"id": 6105695}},
                    ]}).encode()
                else:
                    body = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")) or 0)
                body = json.dumps({"message": "Changes must be made through a merge queue."}).encode()
                self.send_response(405)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0")) or 0) or b"{}")
                q = req.get("query", "")
                if self.path == "/graphql" and "enqueuePullRequest" in q:
                    mq["enqueued"] += 1
                    body = json.dumps({"data": {"enqueuePullRequest": {"mergeQueueEntry": {"id": "MQE_1", "state": "QUEUED"}}}}).encode()
                elif self.path == "/graphql" and "dequeuePullRequest" in q:
                    mq["dequeued"] += 1
                    body = json.dumps({"data": {"dequeuePullRequest": {"mergeQueueEntry": {"id": "MQE_1"}}}}).encode()
                else:
                    body = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        gh_srv, gh_url = _serve(GhHandler)
        self.addCleanup(gh_srv.server_close)
        self.addCleanup(gh_srv.shutdown)
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
        gh = GitHubClient("t", api_base=gh_url)
        dep = {"environment": "uat", "deploy_cmd": ["true"], "smoke_cmd": ["true"], "deploy_timeout_s": 5.0, "smoke_timeout_s": 5.0}
        req_checks = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}

        with tempfile.TemporaryDirectory() as td:
            res = ship_pr(
                repo_slug="sov-canary", pr_number=7, enrolled=enrolled, gh=gh, mirror_dir=td,
                required_checks=req_checks, deploy_config_override=dep, merge_queue_poll_s=0.01,
            )
            self.assertTrue(res["delivered"], res)
            self.assertEqual(res["merge_sha"], merge_sha)
            self.assertEqual((mq["enqueued"], mq["dequeued"]), (1, 0))

            # Timeout dequeues the PR and fails closed.
            mq.update(polls=0, never_merge=True, close_unmerged=False, mutate_head=False)
            res_to = ship_pr(
                repo_slug="sov-canary", pr_number=7, enrolled=enrolled, gh=gh, mirror_dir=td,
                required_checks=req_checks, deploy_config_override=dep, use_merge_queue=True,
                merge_queue_timeout_s=0.03, merge_queue_poll_s=0.01,
            )
            self.assertFalse(res_to["ok"])
            self.assertEqual(res_to["reason"], "merge_queue_failed")
            self.assertEqual(mq["dequeued"], 1)

            # Head SHA mutation during poll fails closed and dequeues.
            mq.update(polls=0, never_merge=False, close_unmerged=False, mutate_head=True)
            res_mut = ship_pr(
                repo_slug="sov-canary", pr_number=7, enrolled=enrolled, gh=gh, mirror_dir=td,
                required_checks=req_checks, deploy_config_override=dep, use_merge_queue=True, merge_queue_poll_s=0.01,
            )
            self.assertFalse(res_mut["ok"])
            self.assertEqual(mq["dequeued"], 2)

    def test_tach_toml_protected_and_review_prompt_includes_story_ac(self):
        from sov_qa.policy import check_changed_paths
        from sov_qa.review import _review_prompt

        with self.assertRaises(PermissionError):
            check_changed_paths(["tach.toml"])
        prompt = _review_prompt(
            "sovereignworks/the-infinite-codex",
            {"number": 9, "title": "CODEX-03a", "head": {"sha": "a" * 40}, "body": "PR body"},
            ["codex_app/api/stories.py"],
            "Skill",
            story_context={"title": "CODEX-03a Story tree", "body": "## Acceptance Criteria\n- Reject NUL with 422"},
        )
        self.assertIn("CODEX-03a Story tree", prompt)
        self.assertIn("Reject NUL with 422", prompt)

    def test_oracle_replay_cookie_persistence_and_uat_auth_file_permissions(self):
        import os
        from http.server import BaseHTTPRequestHandler
        from pathlib import Path

        from sov_qa.oracle import load_uat_auth, replay_qa_plan

        sessions: set[str] = set()

        class AuthApp(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def _send(self, code: int, payload: dict, cookie: str | None = None):
                raw = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0")) or 0) or b"{}")
                if self.path == "/api/auth/login" and body.get("username") == "oracle" and body.get("password") == "uat-secret":
                    sessions.add("tok123")
                    self._send(200, {"username": "oracle"}, cookie="codex_session=tok123; Path=/; HttpOnly")
                elif self.path == "/api/auth/logout":
                    sessions.discard("tok123")
                    self._send(204, {}, cookie="codex_session=; Path=/; Max-Age=0")
                else:
                    self._send(401, {"detail": "invalid"})

            def do_GET(self):
                if self.path == "/api/auth/me":
                    if "codex_session=tok123" in (self.headers.get("Cookie") or "") and "tok123" in sessions:
                        self._send(200, {"username": "oracle"})
                    else:
                        self._send(401, {"detail": "auth required"})
                else:
                    self._send(404, {"detail": "not found"})

        srv, url = _serve(AuthApp)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        with tempfile.TemporaryDirectory() as td:
            auth_file = Path(td) / "uat_auth.json"
            auth_file.write_text(json.dumps({"login_path": "/api/auth/login", "username": "oracle", "password": "uat-secret"}))
            os.chmod(auth_file, 0o644)
            with self.assertRaises(PermissionError):
                load_uat_auth(auth_file)
            os.chmod(auth_file, 0o400)
            uat_auth = load_uat_auth(auth_file)

        plan = {
            "checks": [
                {"name": "me_unauth", "method": "GET", "path": "/api/auth/me", "expect_status": 401},
                {"name": "login", "method": "POST", "path": "/api/auth/login", "use_uat_auth": True, "expect_status": 200, "expect_json_subset": {"username": "oracle"}},
                {"name": "me_auth", "method": "GET", "path": "/api/auth/me", "expect_status": 200, "expect_json_subset": {"username": "oracle"}},
                {"name": "logout", "method": "POST", "path": "/api/auth/logout", "expect_status": 204},
                {"name": "me_after_logout", "method": "GET", "path": "/api/auth/me", "expect_status": 401},
            ]
        }
        rep = replay_qa_plan(plan, url, uat_auth=uat_auth)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["total"], 5)

        bad_plan = {"checks": [{"name": "exfil", "method": "POST", "path": "/api/echo", "use_uat_auth": True, "expect_status": 200}]}
        bad_rep = replay_qa_plan(bad_plan, url, uat_auth=uat_auth)
        self.assertFalse(bad_rep["ok"])
        self.assertEqual(bad_rep["results"][0]["error"], "uat_auth_path_mismatch")

        with tempfile.TemporaryDirectory() as td:
            real_f = Path(td) / "real.json"
            real_f.write_text(json.dumps({"username": "oracle", "password": "uat-secret"}))
            os.chmod(real_f, 0o400)
            link_f = Path(td) / "link.json"
            os.symlink(real_f, link_f)
            with self.assertRaises(PermissionError):
                load_uat_auth(link_f)

        from sov_qa.oracle import run_oracle

        escaped_pw = 'p"a\\ss-é'
        escaped_auth = {"login_path": "/api/auth/login", "username": "oracle", "password": escaped_pw}

        class LeakingAgent:
            def call_and_wait(self, _payload, **_kw):
                return {"id": "c1", "state": "done", "family": "anthropic", "answer": json.dumps({"passed": True, "summary": "ok", "qa_plan": {"checks": [{"name": "bad", "method": "POST", "path": "/api/auth/login", "json": {"username": "oracle", "password": escaped_pw}, "expect_status": 200}]}, "defects": []})}

        leaked = run_oracle(
            repo_slug="sov-canary", uat_url=url,
            enrolled={"owner": "sovereignworks", "external_product_repos": ["sov-canary"]},
            agent=LeakingAgent(), uat_auth=escaped_auth,  # type: ignore[arg-type]
        )
        self.assertFalse(leaked["ok"])
        self.assertEqual(leaked["reason"], "oracle_plan_leaked_uat_password")

    def test_wait_for_ci_fetches_failed_job_logs_and_redirect_strips_auth(self):
        from http.server import BaseHTTPRequestHandler

        from sov_qa.http_util import GitHubClient
        from sov_qa.loop import _wait_for_ci
        from sov_qa.ship import GITHUB_ACTIONS_APP_ID

        sha = "b" * 40
        seen_auth: list[str | None] = []

        class BlobServer(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                seen_auth.append(self.headers.get("Authorization"))
                body = b"prefix\nFAILED tests/test_stories.py::test_nul_422 - AssertionError: 500 != 422\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        blob_srv, blob_url = _serve(BlobServer)
        self.addCleanup(blob_srv.server_close)
        self.addCleanup(blob_srv.shutdown)

        class CiLogGh(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                if self.path.endswith("/check-runs?per_page=100"):
                    body = json.dumps({"check_runs": [{"id": 999, "name": "test", "status": "completed", "conclusion": "failure", "app": {"id": GITHUB_ACTIONS_APP_ID}, "output": {"summary": ""}}]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.endswith("/actions/jobs/999/logs"):
                    self.send_response(302)
                    self.send_header("Location", f"{blob_url}/job999.log")
                    self.end_headers()
                elif self.path.endswith("/actions/jobs/888/logs"):
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example.com/steal")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        srv, gh_url = _serve(CiLogGh)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        gh = GitHubClient("secret-gh-token", api_base=gh_url)
        ok, detail = _wait_for_ci(gh, "sovereignworks", "the-infinite-codex", sha, "test", timeout_s=2.0, poll_s=0.01)
        self.assertFalse(ok)
        self.assertIn("FAILED tests/test_stories.py::test_nul_422", detail)
        self.assertEqual(seen_auth, [None])
        self.assertEqual(gh.get_job_logs("sovereignworks", "the-infinite-codex", 888), "")

    def test_loop_resume_reuses_same_repo_open_pr_and_ignores_forks(self):
        from unittest import mock

        from sov_qa import loop as loop_mod

        sid = "abcdef1234569999"
        sha = "c" * 40
        open_prs = [
            {"number": 99, "head": {"ref": f"story/{sid[:12]}", "sha": sha, "repo": {"full_name": "evil/sov-canary"}}},
            {"number": 42, "head": {"ref": f"story/{sid[:12]}", "sha": sha, "repo": {"full_name": "sovereignworks/sov-canary"}}},
        ]

        class StubAgile:
            def rpc(self, op, **_kw):
                if op == "list_sprints":
                    return [{"id": "sp1", "status": "active"}]
                if op == "list_sprint_stories":
                    return [{"id": sid, "title": "t", "status": "in_review"}]
                if op == "lint_story":
                    return {"ok": True}
                if op == "story_history":
                    return {"story": {"id": sid}, "deliveries": [], "reviews": [{"id": "rev-open", "status": "requested", "target_sha": sha}]}
                return {"ok": True}

        class StubGh:
            def list_open_prs(self, *_a, **_kw):
                return open_prs

        with (
            mock.patch.object(loop_mod, "author_story", side_effect=AssertionError("must_not_reauthor")),
            mock.patch.object(loop_mod, "_wait_for_ci", return_value=(True, "ci_passed")),
            mock.patch.object(loop_mod, "review_pr", return_value={"ok": True, "approved": True, "author_family": "openai"}) as m_rev,
            mock.patch.object(loop_mod, "ship_pr", return_value={"delivered": True, "merge_sha": "d" * 40, "delivery_id": "del1"}),
        ):
            res = loop_mod.run_active_sprint(
                program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp",
                push_url="https://github.com/sovereignworks/sov-canary.git",
                enrolled={"owner": "sovereignworks", "external_product_repos": ["sov-canary"]},
                agent=object(), agile=StubAgile(), gh_builder=StubGh(), gh_reviewer=StubGh(), review_app_id=6105695,  # type: ignore[arg-type]
            )
        self.assertTrue(res["ok"], res)
        self.assertEqual(m_rev.call_args.kwargs["pr_number"], 42)
        self.assertEqual(m_rev.call_args.kwargs["review_id"], "rev-open")

    def test_living_oracle_amendments_applied_and_plan_receives_contract_and_feedback(self):
        from http.server import BaseHTTPRequestHandler
        from pathlib import Path

        from sov_qa.oracle import run_oracle
        from sov_qa.plan import run_plan_stage

        class OkApp(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, uat_url = _serve(OkApp)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        seen_prompts: list[str] = []

        class FakeAgent:
            def call_and_wait(self, payload, **_kw):
                seen_prompts.append(str(payload.get("prompt") or ""))
                if "Active Pre-Sprint Living Oracles" in seen_prompts[-1]:
                    ans = json.dumps({
                        "passed": True,
                        "summary": "evaluated ORC-01 and added ORC-02",
                        "qa_plan": {"checks": [{"name": "ORC-01", "method": "GET", "path": "/healthz", "expect_status": 200}]},
                        "defects": [],
                        "oracle_amendments": [
                            {"oracle_id": "ORC-01", "action": "amend", "direction": "tightened", "after": {"detail": "GET /healthz 200 ok:true"}, "reason": "clarified body", "evidence": "live GET /healthz"},
                            {"oracle_id": "ORC-02", "action": "add", "direction": "added", "after": {"name": "NUL guard", "detail": "reject NUL 422"}, "reason": "found edge case", "evidence": "repro"},
                        ],
                    })
                    return {"id": "orc-call-1", "state": "done", "family": "anthropic", "answer": ans}
                return {"id": "plan-call-1", "state": "done", "family": "anthropic", "lane_key": "claude", "answer": "re-evaluated"}

        class FakeAgile:
            def rpc(self, _op, **_kw):
                return []

        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "contract.json"
            cpath.write_text(json.dumps({
                "version": 1,
                "oracles": [{"id": "ORC-01", "story_code": "S1", "name": "Health", "kind": "http", "detail": "GET /healthz", "check": {"method": "GET", "path": "/healthz", "expect_status": 200}, "status": "active"}],
                "amendments": [], "evaluations": [],
            }))
            enrolled = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"]}
            res = run_oracle(
                repo_slug="sov-canary", uat_url=uat_url, enrolled=enrolled,
                agent=FakeAgent(), oracle_contract_path=cpath,  # type: ignore[arg-type]
            )
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["contract_update"]["applied"], 2)
            self.assertTrue(res["contract_update"]["eval_ok"])
            self.assertEqual(cpath.stat().st_mode & 0o777, 0o644)
            updated = json.loads(cpath.read_text())
            self.assertEqual(updated["version"], 3)
            self.assertTrue(updated["amendments"][0]["needs_human_review"])
            self.assertFalse(updated["amendments"][1]["needs_human_review"])
            self.assertEqual(updated["evaluations"][-1]["contract_version"], 3)
            self.assertEqual(updated["evaluations"][-1]["results"][0]["oracle_id"], "ORC-01")

            # Failing contract HTTP check MUST force passed=False even when model claims passed=True.
            fail_c = Path(td) / "fail_contract.json"
            fail_c.write_text(json.dumps({
                "version": 1,
                "oracles": [{"id": "ORC-99", "story_code": "S1", "name": "Must404", "kind": "http", "detail": "expect 404", "check": {"method": "GET", "path": "/healthz", "expect_status": 404}, "status": "active"}],
                "amendments": [], "evaluations": [],
            }))
            res_fail = run_oracle(
                repo_slug="sov-canary", uat_url=uat_url, enrolled=enrolled,
                agent=FakeAgent(), oracle_contract_path=fail_c,  # type: ignore[arg-type]
            )
            self.assertFalse(res_fail["passed"])
            self.assertFalse(res_fail["contract_update"]["eval_ok"])

            # Explicit missing --oracle-contract MUST fail closed.
            with self.assertRaises(FileNotFoundError):
                run_oracle(repo_slug="sov-canary", uat_url=uat_url, enrolled=enrolled, agent=FakeAgent(), oracle_contract_path=Path(td) / "missing.json")  # type: ignore[arg-type]
            with self.assertRaises(FileNotFoundError):
                run_plan_stage("sprint-review", program_code="CANARY", repo_slug="sov-canary", enrolled=enrolled, agent=FakeAgent(), agile=FakeAgile(), oracle_contract_path=Path(td) / "missing.json")  # type: ignore[arg-type]

            plan_res = run_plan_stage(
                "sprint-review", program_code="CANARY", repo_slug="sov-canary", enrolled=enrolled,
                agent=FakeAgent(), agile=FakeAgile(), sprint_id="sp1",  # type: ignore[arg-type]
                oracle_contract_path=cpath, human_feedback="Keep login screen simpler",
            )
            self.assertTrue(plan_res["ok"])
            self.assertIn("Living Oracle After-Action State", seen_prompts[-1])
            self.assertIn("Keep login screen simpler", seen_prompts[-1])


if __name__ == "__main__":
    unittest.main()
