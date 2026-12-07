"""Real-boundary tests for plan orchestrator, live Oracle Explore-Freeze-Replay, and sprint loop."""
from __future__ import annotations

import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from sov_qa.http_util import AgentClient, AgileClient, GitHubClient
from sov_qa.loop import run_active_sprint
from sov_qa.oracle import freeze_qa_plan, replay_qa_plan, run_oracle
from sov_qa.plan import run_plan_stage


def _serve(handler_cls):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


class TestLifecycleOracleAndLoop(unittest.TestCase):
    def test_oracle_replay_flake_gate_and_lunduke_feedback(self):
        hits = {"flaky": 0}

        class UatApp(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/status":
                    raw = json.dumps({"service": "demo", "ok": True}).encode()
                    self.send_response(200)
                elif self.path == "/flaky":
                    hits["flaky"] += 1
                    raw = b'{"ok":true}' if hits["flaky"] == 1 else b'{"ok":false}'
                    self.send_response(200 if hits["flaky"] == 1 else 500)
                else:
                    raw = b'{"error":"not_found"}'
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        uat_srv, uat_url = _serve(UatApp)
        self.addCleanup(uat_srv.server_close)
        self.addCleanup(uat_srv.shutdown)

        with tempfile.TemporaryDirectory() as td:
            good_plan = {"checks": [{"name": "status", "method": "GET", "path": "/status", "expect_status": 200, "expect_json_subset": {"service": "demo", "ok": True}}]}
            flaky_plan = {"checks": [{"name": "flaky", "method": "GET", "path": "/flaky", "expect_status": 200}]}

            # Flake gate rejects flaky plan (passes run 1, fails run 2)
            bad_freeze = freeze_qa_plan(flaky_plan, uat_url, Path(td) / "flaky.json")
            self.assertFalse(bad_freeze["frozen"])
            self.assertFalse((Path(td) / "flaky.json").exists())

            # Stable plan passes 2/2 consecutive runs -> frozen & replayable
            ok_freeze = freeze_qa_plan(good_plan, uat_url, Path(td) / "stable.json")
            self.assertTrue(ok_freeze["frozen"])
            rep = replay_qa_plan(json.loads((Path(td) / "stable.json").read_text(encoding="utf-8")), uat_url)
            self.assertTrue(rep["ok"])

            # Full run_oracle with a live defect files observation + propose_feedback_story
            ops = []
            next_answer = [json.dumps({
                "passed": False,
                "summary": "Found missing /broken endpoint",
                "qa_plan": good_plan,
                "defects": [{"title": "GET /missing returns 404 instead of 200", "severity": "high", "repro": "GET /missing", "expected": "200", "actual": "404"}],
            })]

            class FakeControl(http.server.BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass

                def do_POST(self):
                    n = int(self.headers.get("Content-Length", "0"))
                    body = json.loads(self.rfile.read(n).decode())
                    if self.path == "/v1/calls":
                        res = {"id": "ora-1", "state": "done", "family": "anthropic", "answer": next_answer[0]}
                    else:
                        ops.append((body["op"], body["args"]))
                        res = {"ok": True, "result": {"id": f"{body['op']}-{len(ops)}"}}
                    raw = json.dumps(res).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            ctl_srv, ctl_url = _serve(FakeControl)
            self.addCleanup(ctl_srv.server_close)
            self.addCleanup(ctl_srv.shutdown)
            res = run_oracle(
                repo_slug="sov-canary",
                uat_url=uat_url,
                enrolled={"owner": "sovereignworks", "external_product_repos": ("sov-canary",)},
                agent=AgentClient("t", base_url=ctl_url),
                agile=AgileClient("t", base_url=ctl_url),
                story_id="st-1",
                delivery_id="del-1",
                author_family="openai",
                plan_out=Path(td) / "oracle_plan.json",
            )
            self.assertTrue(res["ok"])
            self.assertFalse(res["passed"])
            self.assertTrue(res["freeze"]["frozen"])
            self.assertEqual([op for op, _ in ops], ["record_evidence", "record_observation", "propose_feedback_story"])
            obs_args = ops[1][1]
            self.assertEqual(obs_args["kind"], "feedback")
            self.assertEqual(obs_args["severity"], "blocker")
            self.assertEqual(len(res["filed_feedback_stories"]), 1)

    def test_plan_audit_and_loop_only_run_approved_active_sprints_and_pause_on_lint(self):
        state = {
            "sprints": [{"id": "sp-1", "status": "planned"}],
            "stories": [{"id": "st-bad", "title": "vague", "status": "backlog"}],
            "lint_ok": False,
            "ops": [],
        }

        class FakeCtl(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode())
                if self.path == "/v1/calls":
                    res = {"id": "plan-1", "state": "done", "family": "anthropic", "lane_key": "claude/s/opus", "answer": '{"kosher": false}'}
                else:
                    op = body["op"]
                    state["ops"].append((op, body["args"]))
                    if op == "list_sprints":
                        res = {"ok": True, "result": state["sprints"]}
                    elif op == "list_sprint_stories" or op == "query_backlog":
                        res = {"ok": True, "result": state["stories"]}
                    elif op == "lint_story":
                        res = {"ok": True, "result": {"ok": state["lint_ok"], "findings": [] if state["lint_ok"] else ["missing_section:goal"]}}
                    else:
                        res = {"ok": True, "result": {"id": "sp-1", "status": "paused"}}
                raw = json.dumps(res).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv, url = _serve(FakeCtl)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}
        agent, agile = AgentClient("t", base_url=url), AgileClient("t", base_url=url)
        gh = GitHubClient("t", api_base=url)

        # 1. Audit flags unlinted stories deterministically
        aud = run_plan_stage("audit", program_code="CANARY", repo_slug="sov-canary", enrolled=enrolled, agent=agent, agile=agile)
        self.assertFalse(aud["ok"])
        self.assertEqual(len(aud["lint_failures"]), 1)

        # 2. Loop refuses to execute planned (unapproved) sprints -> idle
        idle = run_active_sprint(
            program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp", push_url="https://github.com/sovereignworks/sov-canary.git",
            enrolled=enrolled, agent=agent, agile=agile, gh_builder=gh, gh_reviewer=gh, review_app_id=6105695,
        )
        self.assertTrue(idle["idle"])

        # 3. Once sprint is active, an unlinted story pauses the sprint cleanly
        state["sprints"] = [{"id": "sp-1", "status": "active"}]
        paused = run_active_sprint(
            program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp", push_url="https://github.com/sovereignworks/sov-canary.git",
            enrolled=enrolled, agent=agent, agile=agile, gh_builder=gh, gh_reviewer=gh, review_app_id=6105695,
        )
        self.assertTrue(paused["paused"])
        self.assertEqual(paused["reason"], "story_lint_failed")
        self.assertIn("pause_sprint", [op for op, _ in state["ops"]])


if __name__ == "__main__":
    unittest.main()
