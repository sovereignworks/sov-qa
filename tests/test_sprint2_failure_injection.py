"""Sprint 2 Failure-Injection Crash-Recovery & Cross-Family Failover Proof for sov-qa."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_qa.http_util import AgentClient, AgileClient, GitHubClient, HttpClientError
from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.review_direct import review_direct_pr
from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr

SHA_HEAD = "3" * 40
SHA_MERGE = "4" * 40


class Sprint2FailureInjectionTests(unittest.TestCase):
    def test_mid_review_oauth_outage_and_429_failover_to_next_non_author_family(self) -> None:
        enrolled = {"owner": "sovereignworks", "direct_review_repos": ("sov-pub-kit",)}
        gh = mock.Mock(spec=GitHubClient)
        gh.get_pr.return_value = {
            "number": 21,
            "title": "Release integrity",
            "body": "Body",
            "state": "open",
            "draft": False,
            "user": {"login": "sovworks-builder[bot]"},
            "base": {"sha": "0" * 40},
            "head": {"sha": SHA_HEAD, "ref": "fix/release-integrity"},
        }
        gh.list_pr_file_patches.return_value = [
            {"filename": "sov_pub_kit/sov_validate.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1"}
        ]
        # Seat 1 (anthropic) fails with revoked OAuth; fallback seat (openai) approves cleanly!
        agent = mock.Mock(spec=AgentClient)
        agent.call_and_wait.side_effect = [
            {"id": "c-auth-fail", "state": "failed", "family": "anthropic", "error": "OAuth token revoked"},
            {
                "id": "c-openai-ok",
                "state": "done",
                "family": "openai",
                "answer": json.dumps({"verdict": "APPROVE", "summary": "Verified via failover", "findings": []}),
            },
        ]
        with tempfile.TemporaryDirectory() as td:
            res = review_direct_pr(
                repo_slug="sovereignworks/sov-pub-kit",
                pr_number=21,
                enrolled=enrolled,
                gh=gh,
                agent=agent,
                author_family="google",
                ledger_path=Path(td) / "ledger.json",
                mirror_root=Path(td) / "no-mirrors",
            )
            self.assertTrue(res["approved"], res)
            self.assertEqual(res["reviewer_families"], ["openai"])
            self.assertEqual(agent.call_and_wait.call_count, 2)
            self.assertEqual(agent.call_and_wait.call_args_list[1].args[0]["select"]["family"], "openai")
            gh.create_check_run.assert_called_once()

            # When ALL non-author families fail (429 / timeout / revoked), return retryable infra error without bogus fail check
            gh.reset_mock()
            agent_all_down = mock.Mock(spec=AgentClient)
            agent_all_down.call_and_wait.return_value = {
                "id": "c-429",
                "state": "failed",
                "family": "anthropic",
                "error": "429 rate limited",
            }
            res_down = review_direct_pr(
                repo_slug="sovereignworks/sov-pub-kit",
                pr_number=21,
                enrolled=enrolled,
                gh=gh,
                agent=agent_all_down,
                author_family="google",
                candidate_families=("anthropic", "openai"),
                ledger_path=Path(td) / "ledger2.json",
                mirror_root=Path(td) / "no-mirrors",
            )
            self.assertFalse(res_down["approved"])
            self.assertTrue(res_down["retryable"])
            self.assertEqual(res_down["reason"], "reviewer_infra_failure")
            gh.create_check_run.assert_not_called()

            # Real HttpClientError(429) and TimeoutError exceptions also fail over cleanly!
            gh.reset_mock()
            agent_exc = mock.Mock(spec=AgentClient)
            agent_exc.call_and_wait.side_effect = [
                HttpClientError(429, "rate_limited"),
                TimeoutError("agent poll timed out"),
                {
                    "id": "c-xai-ok",
                    "state": "done",
                    "family": "xai",
                    "answer": json.dumps({"verdict": "APPROVE", "summary": "OK after 429+timeout", "findings": []}),
                },
            ]
            res_exc = review_direct_pr(
                repo_slug="sovereignworks/sov-pub-kit",
                pr_number=21,
                enrolled=enrolled,
                gh=gh,
                agent=agent_exc,
                author_family="google",
                candidate_families=("Anthropic", "OpenAI", "xai"),
                ledger_path=Path(td) / "ledger3.json",
                mirror_root=Path(td) / "no-mirrors",
            )
            self.assertTrue(res_exc["approved"], res_exc)
            self.assertEqual(res_exc["reviewer_families"], ["xai"])

            # 2-seat review where Seat 1 fails over and exhausts remaining families returns retryable infra_error (not RuntimeError!)
            gh.reset_mock()
            gh.list_pr_file_patches.return_value = [
                {"filename": "codex_app/api/auth.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1"}
            ]
            agent_2seat = mock.Mock(spec=AgentClient)
            agent_2seat.call_and_wait.side_effect = [
                {"id": "c-a-down", "state": "failed", "family": "anthropic", "error": "OAuth revoked"},
                {
                    "id": "c-o-ok",
                    "state": "done",
                    "family": "openai",
                    "answer": json.dumps({"verdict": "APPROVE", "summary": "Seat 1 OK", "findings": []}),
                },
            ]
            res_2seat = review_direct_pr(
                repo_slug="sovereignworks/sov-pub-kit",
                pr_number=21,
                enrolled=enrolled,
                gh=gh,
                agent=agent_2seat,
                author_family="google",
                candidate_families=("anthropic", "openai"),
                ledger_path=Path(td) / "ledger4.json",
                mirror_root=Path(td) / "no-mirrors",
            )
            self.assertFalse(res_2seat["approved"])
            self.assertTrue(res_2seat["retryable"])
            self.assertEqual(res_2seat["reason"], "reviewer_infra_failure")
            gh.create_check_run.assert_not_called()

    def test_post_merge_crash_and_deploy_smoke_failure_injection_boundaries(self) -> None:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}
        merged_pr = {
            "number": 88,
            "state": "closed",
            "merged": True,
            "merge_commit_sha": SHA_MERGE,
            "base": {"ref": "main"},
            "head": {"ref": "story/st-88", "sha": SHA_HEAD, "repo": {"full_name": "sovereignworks/sov-canary"}},
            "body": "Sov-Story-Id: st-88",
        }
        gh = mock.Mock(spec=GitHubClient)
        gh.get_pr.return_value = merged_pr
        gh.list_pr_files.return_value = ["app.py"]
        gh.list_check_runs.return_value = [
            {"id": 1, "name": "test", "status": "completed", "conclusion": "success", "app_id": GITHUB_ACTIONS_APP_ID},
            {"id": 2, "name": REVIEW_CHECK_NAME, "status": "completed", "conclusion": "success", "app_id": 6105695},
        ]
        gh.merge_pr.side_effect = AssertionError("merge_pr must never be called on already-merged PR")

        # 1. Inject deploy failure -> fails closed, zero record_delivery, clear diagnostic
        agile_fail = mock.Mock(spec=AgileClient)
        with tempfile.TemporaryDirectory() as td:
            res_deploy_fail = ship_pr(
                repo_slug="sov-canary",
                pr_number=88,
                enrolled=enrolled,
                gh=gh,
                mirror_dir=td,
                required_checks={"test": {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {6105695}},
                agile=agile_fail,
                story_id="st-88",
                review_id="rev-88",
                deploy_config_override={
                    "deploy_cmd": [sys.executable, "-c", "import sys; sys.exit(2)"],
                    "smoke_cmd": [sys.executable, "-c", "print('ok')"],
                    "deploy_timeout_s": 10.0,
                    "smoke_timeout_s": 10.0,
                    "environment": "uat",
                    "idempotent_deploy": True,
                },
                provenance_dir=Path(td) / "prov",
            )
            self.assertFalse(res_deploy_fail["delivered"])
            self.assertEqual(res_deploy_fail["reason"], "deploy_failed")
            agile_fail.rpc.assert_not_called()

            # 2. Inject post-deploy review-merge HTTP 409 conflict on retry -> idempotent success!
            calls: list[str] = []

            class IdempotentAgile(AgileClient):
                def __init__(self) -> None:
                    super().__init__("http://127.0.0.1:1", "tok")

                def rpc(self, method: str, **params):
                    calls.append(method)
                    if method == "record_evidence":
                        return {"id": "ev-88"}
                    if method == "record_delivery":
                        return {"id": "del-88"}
                    if method == "record_review_merge":
                        raise HttpClientError(409, "already_recorded")
                    return {"ok": True}

            res_ok = ship_pr(
                repo_slug="sov-canary",
                pr_number=88,
                enrolled=enrolled,
                gh=gh,
                mirror_dir=td,
                required_checks={"test": {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {6105695}},
                agile=IdempotentAgile(),
                story_id="st-88",
                review_id="rev-88",
                deploy_config_override={
                    "deploy_cmd": [sys.executable, "-c", "print('deploy ok')"],
                    "smoke_cmd": [sys.executable, "-c", "print('smoke ok')"],
                    "deploy_timeout_s": 10.0,
                    "smoke_timeout_s": 10.0,
                    "environment": "uat",
                    "idempotent_deploy": True,
                },
                provenance_dir=Path(td) / "prov",
            )
            self.assertTrue(res_ok["delivered"], res_ok)
            self.assertTrue(res_ok["reconciled_merge"])
            self.assertEqual(
                calls,
                ["record_evidence", "record_delivery", "record_review_merge", "record_observation"],
            )


if __name__ == "__main__":
    unittest.main()
