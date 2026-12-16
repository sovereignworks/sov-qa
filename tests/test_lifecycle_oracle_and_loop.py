"""Real-boundary tests for plan orchestrator, live Oracle Explore-Freeze-Replay, and sprint loop."""
from __future__ import annotations

import json
import random
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_qa.author import author_story
from sov_qa.http_util import AgentClient, AgileClient, GitHubClient
from sov_qa.loop import run_active_sprint
from sov_qa.oracle import freeze_qa_plan, replay_qa_plan, run_oracle
from sov_qa.plan import run_plan_stage
from sov_qa.review import (
    _changed_lines_by_file,
    _finding_in_rereview_scope,
    parse_verdict_json,
    review_pr,
)
from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr
from tests._fixtures import JsonHandler, StubAgile, init_product_repo, serve_http
from tests._fixtures import run_git as _git


class TestLifecycleOracleAndLoop(unittest.TestCase):
    def test_oracle_replay_flake_gate_and_lunduke_feedback(self):
        hits = {"flaky": 0}

        class UatApp(JsonHandler):
            def do_GET(self):
                if self.path == "/status":
                    self.send_json(200, {"service": "demo", "ok": True})
                elif self.path == "/flaky":
                    hits["flaky"] += 1
                    self.send_json(200 if hits["flaky"] == 1 else 500, {"ok": hits["flaky"] == 1})
                elif self.path == "/list":
                    self.send_json(200, [])
                elif self.path == "/null":
                    self.send_json(200, None)
                else:
                    self.send_json(404, {"error": "not_found"})

        _, uat_url = serve_http(UatApp, self)
        with tempfile.TemporaryDirectory() as td:
            good_plan = {"checks": [{"name": "status", "method": "GET", "path": "/status", "expect_status": 200, "expect_json_subset": {"service": "demo", "ok": True}}]}
            flaky_plan = {"checks": [{"name": "flaky", "method": "GET", "path": "/flaky", "expect_status": 200}]}

            # Flake gate rejects flaky plan (passes run 1, fails run 2)
            bad_freeze = freeze_qa_plan(flaky_plan, uat_url, Path(td) / "flaky.json")
            self.assertFalse(bad_freeze["frozen"] or (Path(td) / "flaky.json").exists())

            # Stable plan passes 2/2 consecutive runs -> frozen & replayable
            ok_freeze = freeze_qa_plan(good_plan, uat_url, Path(td) / "stable.json")
            self.assertTrue(ok_freeze["frozen"])
            self.assertTrue(replay_qa_plan(json.loads((Path(td) / "stable.json").read_text(encoding="utf-8")), uat_url)["ok"])

            # Non-object JSON ([] and null) MUST FAIL expect_json_keys / expect_json_subset!
            for bad_path in ("/list", "/null"):
                bad_non_obj = replay_qa_plan({"checks": [{"name": bad_path, "method": "GET", "path": bad_path, "expect_status": 200, "expect_json_keys": ["ok"]}]}, uat_url)
                self.assertFalse(bad_non_obj["ok"], bad_path)
                self.assertIn("not an object", " ".join(bad_non_obj["results"][0]["errors"]))

            # Full run_oracle with a live defect files observation + propose_feedback_story
            ops = []
            next_answer = [json.dumps({"passed": False, "summary": "Found missing /broken endpoint", "qa_plan": good_plan, "defects": [{"title": "GET /missing returns 404 instead of 200", "severity": "high", "repro": "GET /missing", "expected": "200", "actual": "404"}]})]

            class FakeControl(JsonHandler):
                def do_POST(self):
                    body = self.read_json()
                    if self.path == "/v1/calls":
                        res = {"id": "ora-1", "state": "done", "family": "anthropic", "answer": next_answer[0]}
                    else:
                        ops.append((body["op"], body["args"]))
                        res = {"ok": True, "result": {"id": f"{body['op']}-{len(ops)}"}}
                    self.send_json(200, res)

            _, ctl_url = serve_http(FakeControl, self)
            res = run_oracle(repo_slug="sov-canary", uat_url=uat_url, enrolled={"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}, agent=AgentClient("t", base_url=ctl_url), agile=AgileClient("t", base_url=ctl_url), story_id="st-1", delivery_id="del-1", author_family="openai", plan_out=Path(td) / "oracle_plan.json")
            self.assertEqual((res["ok"], res["passed"], res["freeze"]["frozen"], len(res["filed_feedback_stories"])), (True, False, True, 1))
            self.assertEqual([op for op, _ in ops], ["story_history", "record_evidence", "record_observation", "propose_feedback_story"])
            self.assertEqual((ops[2][1]["kind"], ops[2][1]["severity"]), ("feedback", "blocker"))

    def test_plan_audit_and_loop_only_run_approved_active_sprints_and_pause_on_lint(self):
        state = {"sprints": [{"id": "sp-1", "status": "planned"}], "stories": [{"id": "st-bad", "title": "vague", "status": "backlog"}], "lint_ok": False, "ops": []}

        class FakeCtl(JsonHandler):
            def do_POST(self):
                body = self.read_json()
                if self.path == "/v1/calls":
                    res = {"id": "plan-1", "state": "done", "family": "anthropic", "lane_key": "claude/s/opus", "answer": '{"kosher": false}'}
                else:
                    op = body["op"]
                    state["ops"].append((op, body["args"]))
                    if op == "list_sprints":
                        res = {"ok": True, "result": state["sprints"]}
                    elif op in ("list_sprint_stories", "query_backlog"):
                        res = {"ok": True, "result": state["stories"]}
                    elif op == "lint_story":
                        res = {"ok": True, "result": {"ok": state["lint_ok"], "findings": [] if state["lint_ok"] else ["missing_section:goal"]}}
                    else:
                        res = {"ok": True, "result": {"id": "sp-1", "status": "paused"}}
                self.send_json(200, res)

        _, url = serve_http(FakeCtl, self)
        enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}
        agent, agile, gh = AgentClient("t", base_url=url), AgileClient("t", base_url=url), GitHubClient("t", api_base=url)

        # 1. Audit flags unlinted stories deterministically
        aud = run_plan_stage("audit", program_code="CANARY", repo_slug="sov-canary", enrolled=enrolled, agent=agent, agile=agile)
        self.assertEqual((aud["ok"], len(aud["lint_failures"])), (False, 1))

        # 2. Loop refuses to execute planned (unapproved) sprints -> idle
        idle = run_active_sprint(program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp", push_url="https://github.com/sovereignworks/sov-canary.git", enrolled=enrolled, agent=agent, agile=agile, gh_builder=gh, gh_reviewer=gh, review_app_id=6105695)
        self.assertTrue(idle["idle"])

        # 3. Once sprint is active, an unlinted story pauses the sprint cleanly
        state["sprints"] = [{"id": "sp-1", "status": "active"}]
        paused = run_active_sprint(program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp", push_url="https://github.com/sovereignworks/sov-canary.git", enrolled=enrolled, agent=agent, agile=agile, gh_builder=gh, gh_reviewer=gh, review_app_id=6105695)
        self.assertEqual((paused["paused"], paused["reason"]), (True, "story_lint_failed"))
        self.assertIn("pause_sprint", [op for op, _ in state["ops"]])

    def test_review_verdict_requires_concrete_evidence_for_blocking_findings(self):
        vague = parse_verdict_json('{"verdict": "CHANGES_REQUESTED", "summary": "meh", "findings": ["looks suboptimal"]}')
        self.assertEqual((vague["evidence_valid"], vague["grounded_findings"]), (False, []))
        grounded = parse_verdict_json('{"verdict": "CHANGES_REQUESTED", "summary": "broken", "findings": [{"issue": "returns wrong status", "evidence": "app.py:42 returns 500"}]}')
        self.assertEqual((grounded["evidence_valid"], len(grounded["grounded_findings"])), (True, 1))
        self.assertTrue(parse_verdict_json('{"verdict": "APPROVE", "summary": "all tests pass", "findings": []}')["evidence_valid"])

    def test_scoped_rereview_rejects_out_of_scope_findings_and_allows_incremental_or_test_failures(self):
        changed = _changed_lines_by_file([{"filename": "app.py", "patch": "@@ -10,3 +10,5 @@ def f():\n+    return 1\n"}, {"filename": ".eslintrc.js", "patch": "@@ -1,2 +1,3 @@\n+module.exports = {}\n"}])
        self.assertTrue(_finding_in_rereview_scope("app.py:12 wrong return", changed_lines=changed, prior_files=set()))
        self.assertTrue(_finding_in_rereview_scope(".eslintrc.js:2 bad rule", changed_lines=changed, prior_files=set()))
        self.assertTrue(_finding_in_rereview_scope("old.py:5 still broken", changed_lines=changed, prior_files={"old.py"}))
        self.assertTrue(_finding_in_rereview_scope("AssertionError in test_x", changed_lines=changed, prior_files=set()))
        self.assertFalse(_finding_in_rereview_scope("other.py:99 this failed to validate", changed_lines=changed, prior_files=set()))
        self.assertFalse(_finding_in_rereview_scope("app.py:90 untouched line", changed_lines=changed, prior_files=set()))

        with tempfile.TemporaryDirectory() as td:
            ledger, sha1, sha2 = Path(td) / "ledger.json", "1" * 40, "2" * 40
            ledger.write_text(json.dumps({"sovereignworks/sov-canary#3": {"rejected_sha": sha1, "base_sha": "0" * 40, "attempts": 1, "findings": ["app.py:12 missing return"]}}), encoding="utf-8")
            gh = mock.Mock()
            gh.get_pr.return_value = {"number": 3, "title": "Fix", "body": "", "head": {"sha": sha2, "ref": "story/st-3"}, "base": {"ref": "main", "sha": "0" * 40}}
            gh.list_pr_files.return_value = ["app.py", "other.py"]
            gh.get_commit.return_value = {"commit": {"message": "fix\n\nSov-Author-Call-Id: call-r2\n"}}
            gh.compare_commits.return_value = [{"filename": "app.py", "patch": "@@ -10,2 +10,4 @@\n+    return 1\n"}]
            gh.compare_commits_meta.return_value = {"status": "ahead", "merge_base_sha": sha1, "files": gh.compare_commits.return_value}
            agent = mock.Mock()
            agent.get_attestation.return_value = {"id": "call-r2", "state": "done", "family": "openai", "target_repo": "sovereignworks/sov-canary", "target_branch": "story/st-3"}
            agent.call_and_wait.return_value = {"id": "rev-oos", "state": "done", "family": "anthropic", "answer": '{"verdict": "CHANGES_REQUESTED", "summary": "nit", "findings": [{"issue": "untouched file", "evidence": "other.py:99"}]}'}
            res = review_pr(repo_slug="sov-canary", pr_number=3, enrolled={"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}, gh=gh, agent=agent, ledger_path=ledger)
            self.assertEqual((res["ok"], res["retryable"], res["reason"]), (False, True, "out_of_scope_rereview_findings"))
            sent_prompt = agent.call_and_wait.call_args[0][0]["prompt"]
            self.assertIn("SCOPED RE-REVIEW MODE", sent_prompt)
            self.assertIn(sha1, sent_prompt)

    def _run_loop_trial(self, trial: int, ci_mode: str, rev_mode: str, oracle_ok: bool) -> bool:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}
        labels: list[str] = []
        counters = {"author": 0, "ci": 0, "rev": 0}
        agile = StubAgile({"list_sprints": [{"id": f"sp-{trial}", "status": "active"}], "list_sprint_stories": [{"id": f"st-{trial}", "title": "t", "status": "ready"}], "lint_story": {"ok": True, "findings": []}})

        class FakeGH:
            def add_labels(self, owner, short, pr_num, lbls):
                labels.extend(lbls)
                return labels

        def fake_author(*args, **kwargs):
            counters["author"] += 1
            return {"ok": True, "commit_sha": "a" * 40, "pr_number": 7, "review_id": "rr-1"}

        def fake_ci(*args, **kwargs):
            counters["ci"] += 1
            return (True, "ok") if ci_mode == "pass" else ((counters["ci"] >= 2), "ci_err") if ci_mode == "fail_once_then_pass" else (False, "ci_err")

        def fake_rev(*args, **kwargs):
            counters["rev"] += 1
            if rev_mode == "approve" or (rev_mode == "reject_once_then_approve" and counters["rev"] >= 2):
                return {"ok": True, "approved": True, "author_family": "openai", "seats": []}
            return {"ok": True, "approved": False, "reason": "changes_requested", "seats": [{"verdict": "CHANGES_REQUESTED", "summary": "bug", "grounded_findings": ["app.py:1 bug"]}]}

        with (
            mock.patch("sov_qa.loop.author_story", side_effect=fake_author),
            mock.patch("sov_qa.loop._wait_for_ci", side_effect=fake_ci),
            mock.patch("sov_qa.loop.review_pr", side_effect=fake_rev),
            mock.patch("sov_qa.loop.ship_pr", return_value={"ok": True, "delivered": True, "merge_sha": "b" * 40, "delivery_id": "del-1"}),
            mock.patch("sov_qa.loop.run_oracle", return_value={"ok": True, "passed": oracle_ok}),
        ):
            res = run_active_sprint(program_code="CANARY", repo_slug="sov-canary", mirror_dir="/tmp", push_url="https://github.com/sovereignworks/sov-canary.git", enrolled=enrolled, agent=mock.Mock(), agile=agile, gh_builder=FakeGH(), gh_reviewer=FakeGH(), review_app_id=6105695, uat_url="http://127.0.0.1:8089", max_story_attempts=2)

        transitions = [kw["new_status"] for op, kw in agile.calls if op == "transition_story"]
        if res.get("ok"):
            self.assertTrue(oracle_ok)
            self.assertIn("verified", transitions)
            self.assertEqual(labels, [])
            return True
        self.assertTrue(res.get("paused"))
        self.assertNotIn("verified", transitions)
        if res.get("reason") != "oracle_failed":
            self.assertIn("needs-mark", labels)
        return False

    def test_stateful_loop_invariants_rework_needs_mark_and_oracle_gates_verified(self):
        """Stateful randomized trace check: verified NEVER fires unless CI, review, ship, AND oracle pass."""
        rng = random.Random(20261208)
        outcomes = [self._run_loop_trial(trial, rng.choice(["pass", "fail_once_then_pass", "always_fail"]), rng.choice(["approve", "reject_once_then_approve", "always_reject"]), rng.choice([True, False])) for trial in range(25)]
        self.assertGreater(sum(outcomes), 0)
        self.assertGreater(outcomes.count(False), 0)

    def test_author_product_gates_reject_fake_and_weak_tests_and_ship_writes_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            remote, seed, _ = init_product_repo(
                root,
                {
                    "sov-program.toml": f'[program]\nname = "sov-canary"\n[commands]\ntest = ["{sys.executable}", "-m", "unittest", "discover", "-s", "tests"]\n',
                    "app.py": "def ok():\n    return 1\n",
                    "tests/test_app.py": "import unittest\nfrom app import ok\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(ok(), 1)\n",
                },
                bare_name="sov-canary.git",
            )
            # Build a patch with a weak test that ALREADY passes on base -> red-green MUST block push!
            (seed / "tests" / "test_app.py").write_text("import unittest\nfrom app import ok\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(ok(), 1)\n    def test_weak(self):\n        self.assertEqual(ok() + 0, 1)\n", encoding="utf-8")
            fake_agent = mock.Mock()
            fake_agent.call_and_wait.return_value = {"id": "call-weak", "state": "done", "family": "openai", "workspace_patch": _git(seed, "diff") + "\n", "changed_files": ["tests/test_app.py"]}
            enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}
            res = author_story({"id": "st-weak123456", "title": "Weak test", "body": "b", "status": "ready"}, repo_slug="sov-canary", mirror_dir=remote, push_url=str(remote), enrolled=enrolled, agent=fake_agent, max_rounds=1, require_bwrap=bool(shutil.which("bwrap")))
            self.assertEqual((res["ok"], res["last_error"]), (False, "red_green_failed:tests_passed_on_base_not_red"))

            # Editing Python source with NO test change MUST fail closed (missing_tests_for_code_change)
            _git(seed, "checkout", "--", "tests/test_app.py")
            (seed / "app.py").write_text("def ok():\n    return 1\n\ndef extra():\n    return 2\n", encoding="utf-8")
            fake_agent.call_and_wait.return_value = {"id": "call-notest", "state": "done", "family": "openai", "workspace_patch": _git(seed, "diff") + "\n", "changed_files": ["app.py"]}
            res_nt = author_story({"id": "st-notest1234", "title": "No test", "body": "b", "status": "ready"}, repo_slug="sov-canary", mirror_dir=remote, push_url=str(remote), enrolled=enrolled, agent=fake_agent, max_rounds=1, require_bwrap=bool(shutil.which("bwrap")))
            self.assertEqual((res_nt["ok"], res_nt["last_error"]), (False, "missing_tests_for_code_change"))

            # Retryable review_pr retries review on the SAME SHA without churning author_story
            rev_calls, auth_calls = {"n": 0}, {"n": 0}

            def retry_rev(*a, **kw):
                rev_calls["n"] += 1
                if rev_calls["n"] == 1:
                    return {"ok": False, "approved": False, "retryable": True, "reason": "ungrounded_review_findings", "seats": []}
                return {"ok": True, "approved": True, "author_family": "openai", "seats": []}

            def single_auth(*a, **kw):
                auth_calls["n"] += 1
                return {"ok": True, "commit_sha": "a" * 40, "pr_number": 9, "review_id": "rr-9"}

            fake_agile = StubAgile({"list_sprints": [{"id": "sp-r", "status": "active"}], "list_sprint_stories": [{"id": "st-r", "title": "t", "status": "ready"}], "lint_story": {"ok": True, "findings": []}})
            with (
                mock.patch("sov_qa.loop.author_story", side_effect=single_auth),
                mock.patch("sov_qa.loop._wait_for_ci", return_value=(True, "ok")),
                mock.patch("sov_qa.loop.review_pr", side_effect=retry_rev) as m_rev,
                mock.patch("sov_qa.loop.ship_pr", return_value={"ok": True, "delivered": True, "merge_sha": "b" * 40, "delivery_id": "d-1"}) as m_ship,
                mock.patch("sov_qa.loop.run_oracle", return_value={"ok": True, "passed": True}),
            ):
                rev_agile_client = mock.Mock()
                loop_res = run_active_sprint(program_code="CANARY", repo_slug="sov-canary", mirror_dir=remote, push_url=str(remote), enrolled=enrolled, agent=mock.Mock(), agile=fake_agile, agile_reviewer=rev_agile_client, mirror_sync_cmd=[sys.executable, "-c", "pass"], gh_builder=mock.Mock(), gh_reviewer=mock.Mock(), review_app_id=6105695, uat_url="http://127.0.0.1:9999")
            self.assertTrue(loop_res["ok"], loop_res)
            self.assertEqual((auth_calls["n"], rev_calls["n"]), (1, 2))
            self.assertIs(m_rev.call_args.kwargs["agile"], rev_agile_client)
            self.assertIs(m_ship.call_args.kwargs["agile"], rev_agile_client)

            # Failing mirror_sync_cmd MUST pause cleanly with mirror_sync_failed!
            with mock.patch("sov_qa.loop.author_story", side_effect=single_auth):
                bad_sync = run_active_sprint(program_code="CANARY", repo_slug="sov-canary", mirror_dir=remote, push_url=str(remote), enrolled=enrolled, agent=mock.Mock(), agile=fake_agile, mirror_sync_cmd=[sys.executable, "-c", "raise SystemExit(1)"], gh_builder=mock.Mock(), gh_reviewer=mock.Mock(), review_app_id=6105695)
            self.assertEqual((bad_sync["paused"], bad_sync["reason"]), (True, "mirror_sync_failed"))

            # Ship provenance receipt proof (plus environment passed on smoke record_evidence!)
            head_sha, merge_sha, prov_dir = "e" * 40, "f" * 40, root / "prov"
            gh = mock.Mock()
            gh.token = "tok"
            gh.get_pr.return_value = {"head": {"sha": head_sha}, "body": "Sov-Story-Id: st-prov"}
            gh.list_pr_files.return_value = ["app.py"]
            gh.list_check_runs.return_value = [{"id": 1, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"}, {"id": 2, "name": "sov-qa/review", "app_id": 6105695, "status": "completed", "conclusion": "success"}]
            gh.merge_pr.return_value = {"merged": True, "sha": merge_sha}
            ship_ops: list[tuple[str, dict]] = []
            ship_agile = mock.Mock()
            ship_agile.rpc.side_effect = lambda op, **kw: (ship_ops.append((op, kw)) or {"id": f"{op}-1"})
            req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}
            shipped = ship_pr(repo_slug="sov-canary", pr_number=9, enrolled=enrolled, gh=gh, mirror_dir=remote, required_checks=req, agile=ship_agile, story_id="st-prov", review_id="rr-prov", deploy_config_override={"environment": "prod", "deploy_cmd": ["true"], "smoke_cmd": ["true"], "deploy_timeout_s": 10.0, "smoke_timeout_s": 10.0}, provenance_dir=prov_dir)
            self.assertTrue(shipped["delivered"], shipped)
            self.assertEqual(next(kw for op, kw in ship_ops if op == "record_evidence")["environment"], "prod")
            pfile = Path(shipped["provenance_path"])
            self.assertTrue(pfile.is_file())
            prov = json.loads(pfile.read_text(encoding="utf-8"))
            self.assertEqual((prov["merge_sha"], prov["pr_number"]), (merge_sha, 9))

            # Unwritable provenance_dir (file instead of dir) MUST NOT abort delivery!
            not_a_dir = root / "not_a_dir"
            not_a_dir.write_text("x", encoding="utf-8")
            shipped2 = ship_pr(repo_slug="sov-canary", pr_number=9, enrolled=enrolled, gh=gh, mirror_dir=remote, required_checks=req, deploy_config_override={"environment": "uat", "deploy_cmd": ["true"], "smoke_cmd": ["true"], "deploy_timeout_s": 10.0, "smoke_timeout_s": 10.0}, provenance_dir=not_a_dir)
            self.assertTrue(shipped2["delivered"] and shipped2["provenance_path"] is None and shipped2["provenance_error"])


if __name__ == "__main__":
    unittest.main()
