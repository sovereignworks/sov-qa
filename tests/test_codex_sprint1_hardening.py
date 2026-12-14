"""Regression tests for Codex Audit Sprint 1 hardening in sov-qa."""
from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sov_qa import loop as loop_mod
from sov_qa.http_util import AgentClient, AgileClient, GitHubClient, HttpClientError
from sov_qa.oracle import replay_qa_plan, run_oracle
from sov_qa.review import REVIEW_CHECK_NAME, _normalize_finding
from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr


class CodexSprint1HardeningTests(unittest.TestCase):
    def test_review_normalize_finding_requires_real_grounding_not_length_4(self) -> None:
        _, g_vague = _normalize_finding({"issue": "looks risky", "evidence": "maybe wrong"})
        self.assertFalse(g_vague)
        _, g_short = _normalize_finding({"issue": "bug here", "evidence": "abcd"})
        self.assertFalse(g_short)
        txt_file, g_file = _normalize_finding({"issue": "Missing auth check", "evidence": "sov_qa/ship.py:185"})
        self.assertTrue(g_file, txt_file)
        _, g_err = _normalize_finding({"issue": "Crash on empty", "evidence": "AssertionError in test_ship"})
        self.assertTrue(g_err)
        _, g_http = _normalize_finding({"issue": "Endpoint broken", "evidence": "GET /health returned status 500"})
        self.assertTrue(g_http)

    def test_oracle_rejects_vacuous_http_check_and_empty_plan_without_contract(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_GET(self):
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            vacuous = replay_qa_plan({"checks": [{"name": "no_assert", "method": "GET", "path": "/health"}]}, url)
            self.assertFalse(vacuous["ok"])
            self.assertIn("missing_expectation", vacuous["results"][0]["errors"])

            real = replay_qa_plan(
                {"checks": [{"name": "real_assert", "method": "GET", "path": "/health", "expect_status": 200}]},
                url,
            )
            self.assertTrue(real["ok"], real)

            # run_oracle with passed=true but ZERO checks and NO contract must fail closed!
            fake_agent = mock.Mock(spec=AgentClient)
            fake_agent.call_and_wait.return_value = {
                "id": "call-empty",
                "state": "done",
                "family": "openai",
                "answer": json.dumps({"passed": True, "summary": "looks good", "qa_plan": {"checks": []}, "defects": []}),
            }
            enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}
            res = run_oracle(repo_slug="sov-canary", uat_url=url, enrolled=enrolled, agent=fake_agent)
            self.assertFalse(res["passed"], res)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_select_active_sprint_enforces_binding_and_rejects_ambiguity(self) -> None:
        sprints = [{"id": "sp1", "status": "active"}, {"id": "sp2", "status": "active"}]
        sp, reason = loop_mod.select_active_sprint(sprints)
        self.assertIsNone(sp)
        self.assertEqual(reason, "multiple_active_sprints")

        sp2, reason2 = loop_mod.select_active_sprint(sprints, bound_sprint_id="sp2")
        self.assertEqual(reason2, "ok")
        assert sp2 is not None
        self.assertEqual(sp2["id"], "sp2")

        sp_miss, reason_miss = loop_mod.select_active_sprint(sprints, bound_sprint_id="sp_missing")
        self.assertIsNone(sp_miss)
        self.assertEqual(reason_miss, "bound_sprint_not_active:sp_missing")

    def test_post_merge_crash_recovery_reconciles_without_remerging_or_reauthoring(self) -> None:
        sid = "st-crash123456"
        head_sha = "1" * 40
        merge_sha = "2" * 40
        enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}
        merged_pr = {
            "number": 77,
            "state": "closed",
            "merged": True,
            "merged_at": "2026-12-12T00:00:00Z",
            "merge_commit_sha": merge_sha,
            "base": {"ref": "main"},
            "head": {"ref": f"story/{sid[:12]}", "sha": head_sha, "repo": {"full_name": "sovereignworks/sov-canary"}},
            "body": f"Sov-Story-Id: {sid}",
        }

        class CrashGh(GitHubClient):
            def __init__(self) -> None:
                super().__init__("tok")
                self.merge_called = False

            def list_open_prs(self, *_a, **_kw):
                return []

            def list_prs_for_head(self, *_a, **_kw):
                return [merged_pr]

            def get_pr(self, *_a, **_kw):
                return merged_pr

            def list_pr_files(self, *_a, **_kw):
                return ["app.py", "tests/test_app.py"]

            def list_check_runs(self, *_a, **_kw):
                return [
                    {"id": 1, "name": "test", "status": "completed", "conclusion": "success", "app_id": GITHUB_ACTIONS_APP_ID},
                    {"id": 2, "name": REVIEW_CHECK_NAME, "status": "completed", "conclusion": "success", "app_id": 6105695},
                ]

            def merge_pr(self, *_a, **_kw):
                self.merge_called = True
                raise AssertionError("merge_pr must NOT be called for an already-merged PR")

        calls: list[str] = []

        class StubAgile(AgileClient):
            def __init__(self) -> None:
                super().__init__("http://127.0.0.1:1", "tok")

            def rpc(self, method: str, **params):
                calls.append(method)
                if method == "list_sprints":
                    return [{"id": "sp1", "status": "active"}]
                if method == "list_sprint_stories":
                    return [{"id": sid, "title": "[S01] Crash recovery", "status": "in_review"}]
                if method == "lint_story":
                    return {"ok": True}
                if method == "story_history":
                    return {
                        "story": {"id": sid},
                        "deliveries": [],
                        "reviews": [{"id": "rev-77", "status": "approved", "target_sha": head_sha, "author_family": "openai"}],
                    }
                if method == "record_evidence":
                    return {"id": "ev-smoke-77"}
                if method == "record_delivery":
                    return {"id": "del-77"}
                if method == "record_review_merge":
                    # Simulate already-merged review idempotent 409 on retry!
                    raise HttpClientError(409, "review_already_merged")
                return {"ok": True}

        gh = CrashGh()
        agile = StubAgile()
        with tempfile.TemporaryDirectory() as td:
            deploy_override = {
                "deploy_cmd": [sys.executable, "-c", "print('deployed')"],
                "smoke_cmd": [sys.executable, "-c", "print('smoke ok')"],
                "deploy_timeout_s": 30.0,
                "smoke_timeout_s": 30.0,
                "environment": "uat",
                "idempotent_deploy": True,
            }
            ship_res = ship_pr(
                repo_slug="sov-canary", pr_number=77, enrolled=enrolled, gh=gh, mirror_dir=td,
                required_checks={"test": {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {6105695}},
                agile=agile, story_id=sid, review_id="rev-77", deploy_config_override=deploy_override,
                provenance_dir=Path(td) / "prov",
            )
            self.assertTrue(ship_res["delivered"], ship_res)
            self.assertTrue(ship_res["reconciled_merge"])
            self.assertFalse(gh.merge_called)
            self.assertEqual(ship_res["merge_sha"], merge_sha)
            self.assertEqual(ship_res["delivery_id"], "del-77")

            # Also verify run_active_sprint recovers merged PR end-to-end without re-authoring or re-reviewing!
            with (
                mock.patch.object(loop_mod, "author_story", side_effect=AssertionError("must_not_reauthor")),
                mock.patch.object(loop_mod, "review_pr", side_effect=AssertionError("must_not_rereview")),
                mock.patch.object(loop_mod, "ship_pr", return_value=ship_res) as m_ship,
                mock.patch.object(loop_mod, "run_oracle", return_value={"ok": True, "passed": True}),
            ):
                loop_res = loop_mod.run_active_sprint(
                    program_code="CANARY", repo_slug="sov-canary", mirror_dir=td,
                    push_url="https://github.com/sovereignworks/sov-canary.git",
                    enrolled=enrolled, agent=mock.Mock(), agile=agile, gh_builder=gh, gh_reviewer=gh,
                    review_app_id=6105695, uat_url="http://127.0.0.1:9999", bound_sprint_id="sp1",
                )
            self.assertTrue(loop_res["ok"], loop_res)
            self.assertEqual(m_ship.call_args.kwargs["pr_number"], 77)
            self.assertIn("transition_story", calls)


if __name__ == "__main__":
    unittest.main()
