"""Sprint 2 Failure-Injection Crash-Recovery & Cross-Family Failover Proof for sov-qa."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.http_util import HttpClientError
from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.review_direct import review_direct_pr
from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr
from tests._fixtures import QueuedAgent, StubAgile, StubGitHub

SHA_HEAD = "3" * 40
SHA_MERGE = "4" * 40


def _approve_ans(summary: str) -> str:
    return json.dumps({"verdict": "APPROVE", "summary": summary, "findings": []})


class Sprint2FailureInjectionTests(unittest.TestCase):
    def test_mid_review_oauth_outage_and_429_failover_to_next_non_author_family(self) -> None:
        enrolled = {"owner": "sovereignworks", "direct_review_repos": ("sov-pub-kit",)}
        std_patch = [{"filename": "sov_pub_kit/sov_validate.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1"}]
        auth_patch = [{"filename": "codex_app/api/auth.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1"}]

        def _mk_gh(patches: list[dict[str, Any]]) -> StubGitHub:
            return StubGitHub(head_sha=SHA_HEAD, base_sha="0" * 40, head_ref="fix/release-integrity", title="Release integrity", body="Body", patches=patches)

        with tempfile.TemporaryDirectory() as td:
            nm = Path(td) / "no-mirrors"
            # 1. Seat 1 (anthropic) fails with revoked OAuth; fallback seat (openai) approves cleanly.
            gh1 = _mk_gh(std_patch)
            ag1 = QueuedAgent([
                {"id": "c-auth-fail", "state": "failed", "family": "anthropic", "error": "OAuth token revoked"},
                {"id": "c-openai-ok", "state": "done", "family": "openai", "answer": _approve_ans("Verified via failover")},
            ])
            res = review_direct_pr(repo_slug="sovereignworks/sov-pub-kit", pr_number=21, enrolled=enrolled, gh=gh1, agent=ag1, author_family="google", ledger_path=Path(td) / "l1.json", mirror_root=nm)  # type: ignore[arg-type]
            self.assertTrue(res["approved"], res)
            self.assertEqual(res["reviewer_families"], ["openai"])
            self.assertEqual(len(ag1.dispatches), 2)
            self.assertEqual(ag1.dispatches[1]["select"]["family"], "openai")
            self.assertEqual(len(gh1.checks), 1)

            # 2. When ALL non-author families fail (429 / timeout / revoked), return retryable infra error without bogus fail check.
            gh2 = _mk_gh(std_patch)
            ag2 = QueuedAgent([
                {"id": "c-429-1", "state": "failed", "family": "anthropic", "error": "429 rate limited"},
                {"id": "c-429-2", "state": "failed", "family": "anthropic", "error": "429 rate limited"},
                {"id": "c-429-3", "state": "failed", "family": "openai", "error": "429 rate limited"},
            ])
            res_down = review_direct_pr(repo_slug="sovereignworks/sov-pub-kit", pr_number=21, enrolled=enrolled, gh=gh2, agent=ag2, author_family="google", candidate_families=("anthropic", "openai"), ledger_path=Path(td) / "l2.json", mirror_root=nm, retry_backoff_s=0.0)  # type: ignore[arg-type]
            self.assertEqual((res_down["approved"], res_down["retryable"], res_down["reason"], gh2.checks), (False, True, "reviewer_infra_failure", []))

            # 3. Real HttpClientError(429) fails over once to next healthy family cleanly.
            gh3 = _mk_gh(std_patch)
            ag3 = QueuedAgent([
                HttpClientError(429, "rate_limited"),
                {"id": "c-openai-429-ok", "state": "done", "family": "openai", "answer": _approve_ans("OK after 429")},
            ])
            res_exc = review_direct_pr(repo_slug="sovereignworks/sov-pub-kit", pr_number=21, enrolled=enrolled, gh=gh3, agent=ag3, author_family="google", candidate_families=("Anthropic", "OpenAI", "xai"), ledger_path=Path(td) / "l3.json", mirror_root=nm, retry_backoff_s=0.0)  # type: ignore[arg-type]
            self.assertTrue(res_exc["approved"], res_exc)
            self.assertEqual(res_exc["reviewer_families"], ["openai"])

            # 4. 2-seat review where Seat 1 fails over and exhausts remaining families returns retryable infra_error (not RuntimeError).
            gh4 = _mk_gh(auth_patch)
            ag4 = QueuedAgent([
                {"id": "c-a-down", "state": "failed", "family": "anthropic", "error": "OAuth revoked"},
                {"id": "c-o-ok", "state": "done", "family": "openai", "answer": _approve_ans("Seat 1 OK")},
            ])
            res_2seat = review_direct_pr(repo_slug="sovereignworks/sov-pub-kit", pr_number=21, enrolled=enrolled, gh=gh4, agent=ag4, author_family="google", candidate_families=("anthropic", "openai"), ledger_path=Path(td) / "l4.json", mirror_root=nm, retry_backoff_s=0.0)  # type: ignore[arg-type]
            self.assertEqual((res_2seat["approved"], res_2seat["retryable"], res_2seat["reason"], gh4.checks), (False, True, "reviewer_infra_failure", []))

    def test_post_merge_crash_and_deploy_smoke_failure_injection_boundaries(self) -> None:
        enrolled = {"owner": "sovereignworks", "external_product_repos": ("sov-canary",)}
        checks = {SHA_HEAD: [
            {"id": 1, "name": "test", "status": "completed", "conclusion": "success", "app_id": GITHUB_ACTIONS_APP_ID},
            {"id": 2, "name": REVIEW_CHECK_NAME, "status": "completed", "conclusion": "success", "app_id": 6105695},
        ]}
        gh = StubGitHub(
            head_sha=SHA_HEAD, head_ref="story/st-88", head_repo="sovereignworks/sov-canary", base_repo="sovereignworks/sov-canary",
            state="closed", merged=True, merge_commit_sha=SHA_MERGE, body="Sov-Story-Id: st-88",
            patches=[{"filename": "app.py", "patch": "@@ -1 +1 @@"}], checks_by_sha=checks,
            merge_error=HttpClientError(409, "merge_pr must never be called on already-merged PR"),
        )
        req = {"test": {GITHUB_ACTIONS_APP_ID}, REVIEW_CHECK_NAME: {6105695}}

        def _deploy_cfg(deploy_py: str, smoke_py: str) -> dict[str, Any]:
            return {
                "deploy_cmd": [sys.executable, "-c", deploy_py],
                "smoke_cmd": [sys.executable, "-c", smoke_py],
                "deploy_timeout_s": 10.0,
                "smoke_timeout_s": 10.0,
                "environment": "uat",
                "idempotent_deploy": True,
            }

        with tempfile.TemporaryDirectory() as td:
            # 1. Inject deploy failure -> fails closed, zero record_delivery, clear diagnostic.
            agile_fail = StubAgile()
            res_fail = ship_pr(repo_slug="sov-canary", pr_number=88, enrolled=enrolled, gh=gh, mirror_dir=td, required_checks=req, agile=agile_fail, story_id="st-88", review_id="rev-88", deploy_config_override=_deploy_cfg("import sys; sys.exit(2)", "print('ok')"), provenance_dir=Path(td) / "prov")  # type: ignore[arg-type]
            self.assertEqual((res_fail["delivered"], res_fail["reason"], agile_fail.calls, gh.merge_calls), (False, "deploy_failed", [], []))

            # 2. Inject post-deploy review-merge HTTP 409 conflict on retry -> idempotent success.
            def _conflict_409(_kw: dict[str, Any]) -> Any:
                raise HttpClientError(409, "already_recorded")

            agile_ok = StubAgile({"record_evidence": {"id": "ev-88"}, "record_delivery": {"id": "del-88"}, "record_review_merge": _conflict_409})
            res_ok = ship_pr(repo_slug="sov-canary", pr_number=88, enrolled=enrolled, gh=gh, mirror_dir=td, required_checks=req, agile=agile_ok, story_id="st-88", review_id="rev-88", deploy_config_override=_deploy_cfg("print('deploy ok')", "print('smoke ok')"), provenance_dir=Path(td) / "prov")  # type: ignore[arg-type]
            self.assertTrue(res_ok["delivered"], res_ok)
            self.assertTrue(res_ok["reconciled_merge"])
            self.assertEqual([op for op, _ in agile_ok.calls], ["record_evidence", "record_delivery", "record_review_merge", "record_observation"])


if __name__ == "__main__":
    unittest.main()
