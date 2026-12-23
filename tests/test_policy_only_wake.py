"""Isolated unit tests for deterministic policy-only wake and App-backed stale gate-guard rerun."""
from __future__ import annotations

import datetime
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from sov_qa.approval_gate import POLICY_CHECK_NAME, format_policy_gate_summary
from sov_qa.http_util import HttpClientError
from sov_qa.routine_pr import (
    GITHUB_ACTIONS_APP_ID,
    SOVWORKS_REVIEWER_APP_ID,
    RoutinePRTarget,
    reconcile_policy_only_wake,
    reconcile_routine_pr,
)

SHA1 = "1" * 40
BASE1 = "b" * 40
DIG1 = "d" * 64
ENROLLED = {"owner": "sovereignworks", "direct_review_repos": ("sov-qa",)}


class _FakeAgile:
    def rpc(self, op: str, **args: Any) -> Any:
        return []


class _FakeGH:
    def __init__(
        self, *, user_login: str = "sovworks-builder[bot]", patches: list[dict[str, Any]] | None = None,
        checks: list[dict[str, Any]] | None = None, workflow_runs: list[dict[str, Any]] | None = None,
        workflow_jobs: list[dict[str, Any]] | None = None, rerun_error: Exception | None = None,
    ) -> None:
        self.user_login = user_login
        self.patches = patches if patches is not None else [{"filename": "sov_qa/adjudication.py"}]
        self.checks = list(checks or [])
        self.workflow_runs = list(workflow_runs or [])
        self.workflow_jobs = list(workflow_jobs or [])
        self.rerun_error = rerun_error
        self.created_checks: list[dict[str, Any]] = []
        self.rerun_calls: list[int] = []
        self.merge_calls: list[str] = []

    def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        return {
            "number": number, "state": "open", "merged": False, "draft": False, "labels": [],
            "user": {"login": self.user_login},
            "head": {"sha": SHA1}, "base": {"sha": BASE1, "ref": "main"},
            "mergeable": True, "mergeable_state": "clean",
        }

    def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return list(self.patches)

    def get_file_content(self, owner: str, repo: str, rel: str, *, ref: str) -> str | None:
        return f"{ref}:{rel}\n"

    def list_pr_reviews(self, owner: str, repo: int | str, number: int) -> list[dict[str, Any]]:
        return []

    def list_check_runs(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        return list(self.checks)

    def list_workflow_runs_for_sha(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        return list(self.workflow_runs)

    def list_workflow_run_jobs(self, owner: str, repo: str, run_id: int) -> list[dict[str, Any]]:
        return list(self.workflow_jobs)

    def create_check_run(self, owner: str, repo: str, **kw: Any) -> dict[str, Any]:
        rec = {
            "id": 900 + len(self.created_checks), "name": kw["name"], "app_id": SOVWORKS_REVIEWER_APP_ID,
            "status": "completed", "conclusion": kw["conclusion"],
            "completed_at": "2026-12-23T20:00:00Z", "output_summary": kw["summary"],
        }
        self.created_checks.append(rec)
        self.checks.append(rec)
        return rec

    def rerun_failed_jobs(self, owner: str, repo: str, run_id: int) -> None:
        if self.rerun_error is not None:
            err = self.rerun_error
            self.rerun_error = None
            raise err
        self.rerun_calls.append(run_id)

    def merge_pr(self, *args: Any, **kw: Any) -> dict[str, Any]:
        self.merge_calls.append("merged")
        return {"merged": True}


def _stale_guard_jobs(done_at: str = "2026-12-23T19:55:00Z") -> list[dict[str, Any]]:
    return [
        {"name": "gate-guard", "conclusion": "failure", "completed_at": done_at, "steps": [{"name": "Trusted-baseline v3 policy gate guard", "conclusion": "failure"}]},
        {"name": "test", "conclusion": "failure", "completed_at": done_at, "steps": [{"name": "Require gate-guard pass on pull_request", "conclusion": "failure"}]},
    ]


def _failed_ci_checks() -> list[dict[str, Any]]:
    return [
        {"id": 10, "name": "gate-guard", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "failure"},
        {"id": 11, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "failure"},
    ]


def _v3_ok() -> dict[str, Any]:
    return {
        "ok": True, "policy_class": "C", "protected_blob_digest": DIG1,
        "reason": "ok:sovworks_architect+hq", "approved_by": "sovworks_architect+hq",
    }


def _target(origin_author: str = "neon") -> RoutinePRTarget:
    return RoutinePRTarget(
        repo="sovereignworks/sov-qa", pr_number=118, required_ci_checks=("gate-guard", "test"),
        base_ref="main", author_family="google", engineering_owner="neon", origin_author=origin_author,
    )


class TestPolicyOnlyWake(unittest.TestCase):
    def test_missing_unassigned_bot_and_unprotected(self) -> None:
        gh = _FakeGH()
        r_unass = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments={}, enrolled=ENROLLED, gh_read=gh, agile=_FakeAgile())
        self.assertEqual((r_unass["ok"], r_unass["reason"], gh.created_checks), (False, "unassigned_or_revoked_target", []))

        asgn_bot = {("sovereignworks/sov-qa", 118): _target(origin_author="")}
        r_bot = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn_bot, enrolled=ENROLLED, gh_read=gh, agile=_FakeAgile())
        self.assertEqual((r_bot["ok"], r_bot["reason"], gh.created_checks, gh.rerun_calls), (False, "missing_or_bot_pr_author_id", [], []))

        asgn = {("sovereignworks/sov-qa", 118): _target()}
        r_noag = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh, agile=None)
        self.assertEqual((r_noag["ok"], r_noag["reason"], gh.created_checks), (False, "policy_v3_agile_client_required", []))

        gh_unprot = _FakeGH(patches=[{"filename": "tools/runner.py"}])
        r_unprot = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_unprot, agile=_FakeAgile())
        self.assertEqual((r_unprot["ok"], r_unprot["action"], r_unprot["reason"], r_unprot["model_calls"], gh_unprot.created_checks), (True, "noop", "no_protected_files", 0, []))

        with patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value={"ok": False, "policy_class": "C", "reason": "missing_distinct_pair:insufficient_receipts"}):
            r_miss = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh, agile=_FakeAgile())
            self.assertEqual((r_miss["ok"], r_miss["reason"], gh.created_checks, gh.rerun_calls), (False, "missing_distinct_pair:insufficient_receipts", [], []))

    def test_allowed_publishes_once_triggers_single_rerun_and_replays_cleanly(self) -> None:
        asgn = {("sovereignworks/sov-qa", 118): _target()}
        gh = _FakeGH(checks=_failed_ci_checks(), workflow_runs=[{"id": 777, "status": "completed", "conclusion": "failure"}], workflow_jobs=_stale_guard_jobs())
        with tempfile.TemporaryDirectory() as td, patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=_v3_ok()):
            sd = Path(td)
            # dry_run performs zero writes and zero reruns
            r_dry = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh, agile=_FakeAgile(), state_dir=sd, dry_run=True)
            self.assertEqual((r_dry["ok"], r_dry["action"], r_dry["policy_check_published"], gh.created_checks, gh.rerun_calls), (True, "would_rerun_stale_approval_ci", False, [], []))

            # Live wake publishes App check and triggers one rerun (no human timestamp required)
            r1 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh, agile=_FakeAgile(), state_dir=sd)
            self.assertEqual((r1["ok"], r1["action"], r1["policy_check_published"], r1["model_calls"], gh.rerun_calls, gh.merge_calls), (True, "ci_rerun_triggered", True, 0, [777], []))
            self.assertEqual((len(gh.created_checks), gh.created_checks[0]["name"]), (1, POLICY_CHECK_NAME))

            # Replay on same (head_sha, run_id) does NOT duplicate check or rerun
            r2 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh, agile=_FakeAgile(), state_dir=sd)
            self.assertEqual((r2["ok"], r2["action"], r2["policy_check_published"], len(gh.created_checks), gh.rerun_calls), (False, "held", False, 1, [777]))
            self.assertIn("ci_failed_non_stale", r2["reason"])

    def test_held_unrelated_failure_and_revoked_decision_block_rerun(self) -> None:
        asgn = {("sovereignworks/sov-qa", 118): _target()}
        unrelated_jobs = [
            {"name": "gate-guard", "conclusion": "success", "completed_at": "2026-12-23T19:55:00Z", "steps": []},
            {"name": "test", "conclusion": "failure", "completed_at": "2026-12-23T19:56:00Z", "steps": [{"name": "Run pytest", "conclusion": "failure"}]},
        ]
        gh_unrel = _FakeGH(checks=_failed_ci_checks(), workflow_runs=[{"id": 778, "status": "completed", "conclusion": "failure"}], workflow_jobs=unrelated_jobs)
        with tempfile.TemporaryDirectory() as td, patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=_v3_ok()):
            r_unrel = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_unrel, agile=_FakeAgile(), state_dir=Path(td))
            self.assertEqual((r_unrel["ok"], r_unrel["action"], gh_unrel.rerun_calls), (False, "held", []))

        # Even if a prior App policy success check exists, a revoked decision blocks both wake and routine_pr rerun!
        old_summary = format_policy_gate_summary(policy_class="C", head_sha=SHA1, base_sha=BASE1, digest=DIG1, reason="ok:sovworks_architect+hq", approved_by="sovworks_architect+hq")
        stale_app_check = {"id": 500, "name": POLICY_CHECK_NAME, "app_id": SOVWORKS_REVIEWER_APP_ID, "status": "completed", "conclusion": "success", "completed_at": "2026-12-23T19:59:00Z", "output_summary": old_summary}
        gh_rev = _FakeGH(checks=[*_failed_ci_checks(), stale_app_check], workflow_runs=[{"id": 779, "status": "completed", "conclusion": "failure"}], workflow_jobs=_stale_guard_jobs())
        rev_res = {"ok": False, "policy_class": "C", "reason": "missing_distinct_pair:revoked_by:hq"}
        with tempfile.TemporaryDirectory() as td, patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=rev_res):
            r_rev = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_rev, agile=_FakeAgile(), state_dir=Path(td))
            self.assertEqual((r_rev["ok"], r_rev["reason"], gh_rev.created_checks, gh_rev.rerun_calls), (False, "missing_distinct_pair:revoked_by:hq", [], []))

            # Also verify reconcile_routine_pr holds revoked decision before rerun
            r_rout = reconcile_routine_pr(_target(), enrolled=ENROLLED, gh_read=gh_rev, gh_merge=gh_rev, review_runner=lambda *a, **k: self.fail("model review must not run"), state_dir=Path(td), agile=_FakeAgile())
            self.assertEqual((r_rout["ok"], r_rout["reason"], gh_rev.rerun_calls), (False, "missing_distinct_pair:revoked_by:hq", []))

    def test_lost_response_persists_before_post_prevents_duplicate_and_reconciles_attempt(self) -> None:
        asgn = {("sovereignworks/sov-qa", 118): _target()}

        class _AcceptThenTimeoutGH(_FakeGH):
            def rerun_failed_jobs(self, owner: str, repo: str, run_id: int) -> None:
                self.rerun_calls.append(run_id)
                raise TimeoutError("response lost after GitHub accepted POST")

        gh_lost = _AcceptThenTimeoutGH(
            checks=_failed_ci_checks(),
            workflow_runs=[{"id": 51424731537, "status": "completed", "conclusion": "failure", "run_attempt": 1}],
            workflow_jobs=_stale_guard_jobs(),
        )
        with tempfile.TemporaryDirectory() as td, patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=_v3_ok()):
            sd = Path(td)
            # Wake 1 accepts server-side then loses response -> persisted pending_unknown before POST
            r1 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_lost, agile=_FakeAgile(), state_dir=sd)
            self.assertEqual((r1["ok"], r1["action"], r1["reason"], gh_lost.rerun_calls), (False, "held", "ci_rerun_outcome_unknown:TimeoutError", [51424731537]))
            # Wakes 2 and 3 with still-stale GET send ZERO duplicate POSTs!
            r2 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_lost, agile=_FakeAgile(), state_dir=sd)
            r3 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_lost, agile=_FakeAgile(), state_dir=sd)
            self.assertEqual((r2["reason"], r3["reason"], gh_lost.rerun_calls), ("ci_rerun_outcome_unknown", "ci_rerun_outcome_unknown", [51424731537]))
            st = json.loads((sd / "sovereignworks__sov-qa__118.json").read_text(encoding="utf-8"))
            self.assertEqual((st["ci_reruns"][f"{SHA1}:51424731537"]["status"], st["ci_reruns"][f"{SHA1}:51424731537"]["pre_run_attempt"]), ("pending_unknown", 1))
            # Once live GET shows run_attempt incremented (1 -> 2), reconcile confirms triggered with 0 extra POSTs!
            gh_lost.workflow_runs = [{"id": 51424731537, "status": "completed", "conclusion": "failure", "run_attempt": 2}]
            r4 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_lost, agile=_FakeAgile(), state_dir=sd)
            self.assertEqual((r4["ok"], r4["action"], r4["reason"], gh_lost.rerun_calls), (True, "waiting", "ci_rerun_confirmed_active", [51424731537]))
            st2 = json.loads((sd / "sovereignworks__sov-qa__118.json").read_text(encoding="utf-8"))
            self.assertEqual((st2["ci_reruns"][f"{SHA1}:51424731537"]["status"], st2["ci_reruns"][f"{SHA1}:51424731537"]["confirmed_attempt"]), ("triggered", 2))

        # HTTP 5xx and status=0 (wrapped URLError/TimeoutError from http_util.http_json) stay pending_unknown (no blind retry)
        for err, run_id, expected in (
            (HttpClientError(502, "bad_gateway"), 882, "ci_rerun_outcome_unknown:http_502"),
            (HttpClientError(0, "timed out"), 884, "ci_rerun_outcome_unknown:http_0"),
        ):
            with self.subTest(status=err.status):
                class _ErrOnceCountGH(_FakeGH):
                    def __init__(self, exc: HttpClientError, **kw: Any) -> None:
                        super().__init__(**kw)
                        self._exc = exc

                    def rerun_failed_jobs(self, owner: str, repo: str, rid: int) -> None:
                        self.rerun_calls.append(rid)
                        raise self._exc

                gh_amb = _ErrOnceCountGH(err, checks=_failed_ci_checks(), workflow_runs=[{"id": run_id, "status": "completed", "conclusion": "failure", "run_attempt": 1}], workflow_jobs=_stale_guard_jobs())
                with tempfile.TemporaryDirectory() as td, patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=_v3_ok()):
                    sd = Path(td)
                    ra = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_amb, agile=_FakeAgile(), state_dir=sd)
                    rb = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_amb, agile=_FakeAgile(), state_dir=sd)
                    rc = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_amb, agile=_FakeAgile(), state_dir=sd)
                    self.assertEqual((ra["reason"], rb["reason"], rc["reason"], gh_amb.rerun_calls), (expected, "ci_rerun_outcome_unknown", "ci_rerun_outcome_unknown", [run_id]))

        # Known HTTP 403 refusal is bounded (retries up to cap=2, then holds deterministically)
        gh_403 = _FakeGH(checks=_failed_ci_checks(), workflow_runs=[{"id": 881, "status": "completed", "conclusion": "failure", "run_attempt": 1}], workflow_jobs=_stale_guard_jobs(), rerun_error=HttpClientError(403, "actions_write_required"))
        with tempfile.TemporaryDirectory() as td, patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=_v3_ok()):
            sd = Path(td)
            r_403 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_403, agile=_FakeAgile(), state_dir=sd)
            self.assertEqual((r_403["ok"], r_403["reason"], gh_403.rerun_calls), (False, "ci_rerun_refused:403", []))
            r_403_retry = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_403, agile=_FakeAgile(), state_dir=sd)
            self.assertEqual((r_403_retry["ok"], r_403_retry["action"], gh_403.rerun_calls), (True, "ci_rerun_triggered", [881]))

        # Persistent HTTP 403 hits refusal cap=2 and stops calling POST
        class _Always403GH(_FakeGH):
            def rerun_failed_jobs(self, owner: str, repo: str, run_id: int) -> None:
                self.rerun_calls.append(run_id)
                raise HttpClientError(403, "actions_write_required")

        gh_cap = _Always403GH(checks=_failed_ci_checks(), workflow_runs=[{"id": 883, "status": "completed", "conclusion": "failure", "run_attempt": 1}], workflow_jobs=_stale_guard_jobs())
        with tempfile.TemporaryDirectory() as td, patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=_v3_ok()):
            sd = Path(td)
            c1 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_cap, agile=_FakeAgile(), state_dir=sd)
            c2 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_cap, agile=_FakeAgile(), state_dir=sd)
            c3 = reconcile_policy_only_wake("sovereignworks/sov-qa", 118, assignments=asgn, enrolled=ENROLLED, gh_read=gh_cap, agile=_FakeAgile(), state_dir=sd)
            self.assertEqual((c1["reason"], c2["reason"], c3["reason"], len(gh_cap.rerun_calls)), ("ci_rerun_refused:403", "ci_rerun_refused:403", "ci_rerun_refusal_cap_reached", 2))

    def test_routine_pr_reruns_with_verified_app_policy_check_without_human_review(self) -> None:
        now_iso = datetime.datetime.now(datetime.UTC).isoformat()
        summary = format_policy_gate_summary(policy_class="C", head_sha=SHA1, base_sha=BASE1, digest=DIG1, reason="ok:sovworks_architect+hq", approved_by="sovworks_architect+hq")
        app_check = {"id": 601, "name": POLICY_CHECK_NAME, "app_id": SOVWORKS_REVIEWER_APP_ID, "status": "completed", "conclusion": "success", "completed_at": now_iso, "output_summary": summary}
        gh = _FakeGH(checks=[*_failed_ci_checks(), app_check], workflow_runs=[{"id": 990, "status": "completed", "conclusion": "failure"}], workflow_jobs=_stale_guard_jobs())
        with tempfile.TemporaryDirectory() as td, patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=_v3_ok()):
            res = reconcile_routine_pr(
                _target(), enrolled=ENROLLED, gh_read=gh, gh_merge=gh,
                review_runner=lambda *a, **k: self.fail("model review must not run"),
                state_dir=Path(td), agile=_FakeAgile(),
            )
            self.assertEqual((res["ok"], res["action"], res["reason"], res["human_approved_by"], gh.rerun_calls, gh.merge_calls), (True, "ci_rerun_triggered", "stale_approval_gate_rerun", f"app:{SOVWORKS_REVIEWER_APP_ID}", [990], []))


if __name__ == "__main__":
    unittest.main()
