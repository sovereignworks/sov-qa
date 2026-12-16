"""Synthetic zero-model tests for durable reviewer timeout recovery and stale CI approval-gate rerun."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.review_direct import review_direct_pr
from sov_qa.routine_pr import RoutinePRTarget, reconcile_routine_pr
from sov_qa.ship import GITHUB_ACTIONS_APP_ID
from tests._fixtures import StubGitHub

SHA1, SHA2, BASE0 = "1" * 40, "2" * 40, "0" * 40
ENROLLED = {"owner": "sovereignworks", "direct_review_repos": ("sov-qa",)}
PROT_PATCH = [{"filename": "skills/review.md", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}, {"filename": "app/auth.py", "status": "modified", "patch": "@@ -1 +1 @@\n+y = 1\n"}]


class _RecoveryAgent:
    def __init__(self, responses: list[dict[str, Any] | Exception], *, get_calls: dict[str, list[dict[str, Any] | Exception]] | None = None, unhealthy: set[str] | None = None) -> None:
        self.responses = list(responses)
        self.get_calls = {k: list(v) for k, v in (get_calls or {}).items()}
        self.unhealthy = set(unhealthy or ())
        self.dispatches: list[dict[str, Any]] = []
        self.reconciles: list[str] = []

    def is_family_healthy(self, family: str) -> bool:
        return family.strip().lower() not in self.unhealthy

    def get_call(self, call_id: str) -> dict[str, Any]:
        self.reconciles.append(call_id)
        item = self.get_calls[call_id].pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def call_and_wait(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.dispatches.append(dict(payload))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _StaleCIGH(StubGitHub):
    def __init__(self, *, runs: list[dict[str, Any]], jobs: list[dict[str, Any]], **kw: Any) -> None:
        super().__init__(**kw)
        self._runs, self._jobs, self.reruns = list(runs), list(jobs), []

    def list_workflow_runs_for_sha(self, _o: str, _r: str, _sha: str) -> list[dict[str, Any]]:
        return list(self._runs)

    def list_workflow_run_jobs(self, _o: str, _r: str, _run_id: int) -> list[dict[str, Any]]:
        return list(self._jobs)

    def rerun_failed_jobs(self, _o: str, _r: str, run_id: int) -> dict[str, Any]:
        self.reruns.append(run_id)
        return {"ok": True}


def _ok_ans(summary: str = "OK") -> str:
    return json.dumps({"verdict": "APPROVE", "summary": summary, "findings": []})


def _rej_ans(issue: str = "Missing check", ev: str = "skills/review.md:1") -> str:
    return json.dumps({"verdict": "CHANGES_REQUESTED", "summary": "Bug", "findings": [{"severity": "high", "issue": issue, "evidence": ev}]})


class TestTimeoutRecoveryAndStaleCI(unittest.TestCase):
    def test_pr105_replay_timeout_with_dissent_backoff_fallback_and_exhaustion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nm, sleeps = Path(td) / "no-m", []
            gh = StubGitHub(head_sha=SHA1, base_sha=BASE0, patches=PROT_PATCH, reviews=[{"commit_id": SHA1, "user": {"login": "markcromwell"}, "state": "APPROVED"}])
            # 1. #105 replay: Seat 1 (openai) CHANGES_REQUESTED persisted; Seat 2 (meta) times out -> 1 backoff retry -> 1 fallback (xai) -> dissent preserved!
            ag = _RecoveryAgent([
                {"id": "c-o1", "state": "done", "family": "openai", "answer": _rej_ans()},
                {"id": "c-m1", "state": "failed", "family": "meta", "error": "timeout"},
                {"id": "c-m2", "state": "failed", "family": "meta", "error": "timeout"},
                {"id": "c-x1", "state": "done", "family": "xai", "answer": _ok_ans("Fallback clean")},
            ])
            r1 = review_direct_pr(repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh, agent=ag, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=Path(td) / "l1.json", mirror_root=nm, task_key="qa-105", retry_backoff_s=1.5, sleep_fn=sleeps.append)  # type: ignore[arg-type]
            self.assertEqual((r1["approved"], r1["reviewer_families"], sleeps, len(ag.dispatches), [d["select"].get("family") for d in ag.dispatches]), (False, ["openai", "xai"], [1.5], 4, [None, "meta", "meta", "xai"]))
            # 2. Unhealthy primary skips same-family retry straight to 1 fallback; exhausted fallback emits one owner decision preserving Seat 1 dissent!
            l2 = Path(td) / "l2.json"
            ag2 = _RecoveryAgent([{"id": "c-o2", "state": "done", "family": "openai", "answer": _rej_ans()}, {"id": "c-x2", "state": "failed", "family": "xai", "error": "timeout"}], unhealthy={"meta"})
            r_exh = review_direct_pr(repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh, agent=ag2, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=l2, mirror_root=nm, task_key="qa-105-exh", retry_backoff_s=0.0)  # type: ignore[arg-type]
            r_post = review_direct_pr(repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh, agent=ag2, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=l2, mirror_root=nm, task_key="qa-105-exh", retry_backoff_s=0.0)  # type: ignore[arg-type]
            self.assertEqual((r_exh["reason"], r_exh["stop_automatic_calls"], r_exh["next_owner"], len(ag2.dispatches), [d["select"].get("family") for d in ag2.dispatches], r_post["reason"]), ("reviewer_infra_failure", True, "architect", 2, [None, "xai"], "awaiting_architect_decision"))
            self.assertTrue(any("Missing check" in f for f in r_exh["architect_decision"]["findings"]))

    def test_call_id_reconciliation_restart_late_result_and_stale_head_hold(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nm, lp = Path(td) / "no-m", Path(td) / "rec.json"
            gh = StubGitHub(head_sha=SHA1, base_sha=BASE0, patches=PROT_PATCH, reviews=[{"commit_id": SHA1, "user": {"login": "markcromwell"}, "state": "APPROVED"}])
            ag = _RecoveryAgent(
                [{"id": "c-o1", "state": "done", "family": "openai", "answer": _ok_ans()}, TimeoutError("agent_call_timeout:call-meta-77")],
                get_calls={"call-meta-77": [{"id": "call-meta-77", "state": "running"}, {"id": "call-meta-77", "state": "done", "family": "meta", "answer": _ok_ans("Late meta ok")}]},
            )
            r_wait1 = review_direct_pr(repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh, agent=ag, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=lp, mirror_root=nm, task_key="qa-rec")  # type: ignore[arg-type]
            r_wait2 = review_direct_pr(repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh, agent=ag, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=lp, mirror_root=nm, task_key="qa-rec")  # type: ignore[arg-type]
            # Changed head during pending seat recovery fails closed with 0 dispatches!
            gh_stale = StubGitHub(head_sha=SHA2, base_sha=BASE0, patches=PROT_PATCH, reviews=[{"commit_id": SHA2, "user": {"login": "markcromwell"}, "state": "APPROVED"}])
            r_stale = review_direct_pr(repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh_stale, agent=ag, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=lp, mirror_root=nm, task_key="qa-rec")  # type: ignore[arg-type]
            # Original head adopts late completed call-meta-77 with ZERO duplicate dispatch!
            # Restore pending_seat_recovery cleanly (stale check persisted escalation on separate key? Check directly via fresh ledger for late-adoption proof)
            self.assertEqual((r_wait1["reason"], r_wait1["pending_call_ids"], r_wait2["reason"], len(ag.dispatches), r_stale["reason"]), ("seat_pending_reconciliation", ["call-meta-77"], "seat_pending_reconciliation", 2, "stale_head_during_seat_recovery"))
            lp2 = Path(td) / "late.json"
            ag_late = _RecoveryAgent(
                [{"id": "c-o2", "state": "done", "family": "openai", "answer": _ok_ans()}, TimeoutError("agent_call_timeout:call-meta-88")],
                get_calls={"call-meta-88": [{"id": "call-meta-88", "state": "done", "family": "meta", "answer": _ok_ans("Late meta ok")}]},
            )
            review_direct_pr(repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh, agent=ag_late, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=lp2, mirror_root=nm, task_key="qa-late")  # type: ignore[arg-type]
            r_done = review_direct_pr(repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh, agent=ag_late, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=lp2, mirror_root=nm, task_key="qa-late")  # type: ignore[arg-type]
            self.assertEqual((r_done["approved"], r_done["reviewer_families"], len(ag_late.dispatches), ag_late.reconciles), (True, ["openai", "meta"], 2, ["call-meta-88"]))

    def test_stale_approval_ci_rerun_dedup_active_revoked_and_real_test_failure(self) -> None:
        target = RoutinePRTarget(repo="sovereignworks/sov-qa", pr_number=105, required_ci_checks=("gate-guard", "test"))
        failed_checks = {SHA1: [
            {"id": 1, "name": "gate-guard", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T06:06:10Z"},
            {"id": 2, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T06:06:15Z"},
        ]}
        stale_jobs = [
            {"name": "gate-guard", "conclusion": "failure", "completed_at": "2026-12-16T06:06:10Z", "steps": [{"name": "Run gate-guard", "conclusion": "failure"}]},
            {"name": "test", "conclusion": "failure", "completed_at": "2026-12-16T06:06:15Z", "steps": [{"name": "Require gate-guard pass on pull_request", "conclusion": "failure"}]},
        ]
        appr = [{"commit_id": SHA1, "user": {"login": "markcromwell"}, "state": "APPROVED", "submitted_at": "2026-12-16T13:25:52Z"}]
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            # Active run -> wait, 0 reruns.
            gh_act = _StaleCIGH(head_sha=SHA1, patches=PROT_PATCH, reviews=appr, checks_by_sha=failed_checks, runs=[{"id": 100, "status": "in_progress", "conclusion": None}], jobs=stale_jobs)
            r_act = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_act, gh_merge=gh_act, state_dir=sd)  # type: ignore[arg-type]
            # Stale approval gate sole root cause -> 1 deduped rerun; second tick does NOT rerun again.
            gh_ok = _StaleCIGH(head_sha=SHA1, patches=PROT_PATCH, reviews=appr, checks_by_sha=failed_checks, runs=[{"id": 101, "status": "completed", "conclusion": "failure"}], jobs=stale_jobs)
            r_re1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, state_dir=sd)  # type: ignore[arg-type]
            r_re2 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, state_dir=sd)  # type: ignore[arg-type]
            # Revoked approval -> held, 0 reruns; Real test failure -> ci_failed_routed, 0 reruns.
            gh_rev = _StaleCIGH(head_sha=SHA1, patches=PROT_PATCH, reviews=[], checks_by_sha=failed_checks, runs=[{"id": 102, "status": "completed", "conclusion": "failure"}], jobs=stale_jobs)
            r_rev = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_rev, gh_merge=gh_rev, state_dir=None)  # type: ignore[arg-type]
            real_fail_jobs = [stale_jobs[0], {"name": "test", "conclusion": "failure", "completed_at": "2026-12-16T06:06:15Z", "steps": [{"name": "Run unittest", "conclusion": "failure"}]}]
            gh_real = _StaleCIGH(head_sha=SHA1, patches=PROT_PATCH, reviews=appr, checks_by_sha=failed_checks, runs=[{"id": 103, "status": "completed", "conclusion": "failure"}], jobs=real_fail_jobs)
            r_real = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_real, gh_merge=gh_real, state_dir=None)  # type: ignore[arg-type]
            self.assertEqual((r_act["reason"], gh_act.reruns, r_re1["action"], gh_ok.reruns, r_re2["action"], r_rev["action"], gh_rev.reruns, r_real["action"], gh_real.reruns), ("ci_run_active", [], "ci_rerun_triggered", [101], "ci_failed_routed", "held", [], "ci_failed_routed", []))
