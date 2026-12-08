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
        mq = {"enqueued": 0, "polls": 0, "close_unmerged": False}

        class GhHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.endswith("/pulls/7"):
                    mq["polls"] += 1
                    merged = (not mq["close_unmerged"]) and mq["polls"] >= 2
                    state = "closed" if (merged or mq["close_unmerged"]) else "open"
                    body = json.dumps({
                        "number": 7, "node_id": "PR_kwDO123", "state": state,
                        "merged": merged, "merge_commit_sha": merge_sha if merged else None,
                        "head": {"sha": head_sha}, "body": "",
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
                if self.path == "/graphql" and "enqueuePullRequest" in req.get("query", ""):
                    mq["enqueued"] += 1
                    body = json.dumps({"data": {"enqueuePullRequest": {"mergeQueueEntry": {"id": "MQE_1", "state": "QUEUED"}}}}).encode()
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
            # 1. Auto-fallback from 405 "merge queue" -> GraphQL enqueuePullRequest -> merged!
            res = ship_pr(
                repo_slug="sov-canary", pr_number=7, enrolled=enrolled, gh=gh, mirror_dir=td,
                required_checks=req_checks, deploy_config_override=dep, merge_queue_poll_s=0.01,
            )
            self.assertTrue(res["delivered"], res)
            self.assertEqual(res["merge_sha"], merge_sha)
            self.assertEqual(mq["enqueued"], 1)

            # 2. Explicit use_merge_queue=True when PR closes unmerged fails closed!
            mq["polls"] = 0
            mq["close_unmerged"] = True
            res_fail = ship_pr(
                repo_slug="sov-canary", pr_number=7, enrolled=enrolled, gh=gh, mirror_dir=td,
                required_checks=req_checks, deploy_config_override=dep, use_merge_queue=True, merge_queue_poll_s=0.01,
            )
            self.assertFalse(res_fail["ok"])
            self.assertEqual(res_fail["reason"], "merge_queue_failed")


if __name__ == "__main__":
    unittest.main()
