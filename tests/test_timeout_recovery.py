"""Synthetic zero-model tests for durable reviewer timeout recovery and stale CI approval-gate rerun."""
from __future__ import annotations

import json
import tempfile
import unittest
from functools import partial
from pathlib import Path
from typing import Any
from unittest import mock

from sov_qa.http_util import AgentClient, HttpClientError
from sov_qa.review_direct import review_direct_pr
from sov_qa.routine_pr import RoutinePRTarget, reconcile_routine_pr
from sov_qa.ship import GITHUB_ACTIONS_APP_ID
from tests._fixtures import QueuedAgent, StubGitHub, json_server

SHA1, SHA2, BASE0 = "1" * 40, "2" * 40, "0" * 40
ENROLLED = {"owner": "sovereignworks", "direct_review_repos": ("sov-qa",)}
PROT_PATCH = [{"filename": "skills/review.md", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}, {"filename": "app/auth.py", "status": "modified", "patch": "@@ -1 +1 @@\n+y = 1\n"}]


OK_ANS = json.dumps({"verdict": "APPROVE", "summary": "OK", "findings": []})
REJ_ANS = json.dumps({"verdict": "CHANGES_REQUESTED", "summary": "Bug", "findings": [{"severity": "high", "issue": "Missing check", "evidence": "skills/review.md:1"}]})
VERDICT = {"ok": True, "reason": "verified", "approved_by": "fixture", "policy_class": "C", "protected_blob_digest": "d" * 64}


def _run_rev(gh: Any, ag: Any, lp: Path, nm: Path, tk: str, **kw: Any) -> dict[str, Any]:
    with mock.patch("sov_qa.review_direct.evaluate_v3_policy_gate", return_value=VERDICT):
        return review_direct_pr(agile=mock.Mock(), repo_slug="sovereignworks/sov-qa", pr_number=105, enrolled=ENROLLED, gh=gh, agent=ag, author_family="google", alias=None, candidate_families=("openai", "meta", "xai"), ledger_path=lp, mirror_root=nm, task_key=tk, **kw)  # type: ignore[arg-type]


class TestTimeoutRecoveryAndStaleCI(unittest.TestCase):
    def test_missing_family_keeps_unattempted_seat_resumable(self) -> None:
        for first in (OK_ANS, REJ_ANS):
            with self.subTest(first=first), tempfile.TemporaryDirectory() as td:
                gh = StubGitHub(head_sha=SHA1, base_sha=BASE0, patches=[dict(PROT_PATCH[0], filename="sov_qa/author.py")])
                agent = QueuedAgent([
                    {"id": "c-a1", "state": "done", "family": "anthropic", "answer": first.replace("skills/review.md", "sov_qa/author.py")},
                    {"id": "c-x1", "state": "done", "family": "xai", "answer": OK_ANS},
                ])

                review = partial(
                    review_direct_pr, repo_slug="sovereignworks/sov-qa", pr_number=121, enrolled=ENROLLED,
                    gh=gh, agent=agent, author_family="openai", alias=None,
                    ledger_path=Path(td) / "ledger.json", mirror_root=Path(td) / "absent", task_key="qa-121",
                )
                for _ in range(2):
                    held = review(candidate_families=("anthropic",))
                    self.assertFalse(held["approved"])
                    self.assertEqual(held["reason"], "missing_reviewer_family")
                    self.assertTrue(held["stop_automatic_calls"])
                    self.assertEqual(len(agent.dispatches), 1)
                done = review(candidate_families=("anthropic", "xai"))
                self.assertEqual(done["approved"], first == OK_ANS)
                self.assertEqual([x["call_id"] for x in done["seats"]], ["c-a1", "c-x1"])
                self.assertEqual(len(agent.dispatches), 2)

    def test_resumed_escalation_preserves_timeout_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "ledger.json"
            agent = QueuedAgent([
                {"id": "first", "state": "done", "family": "anthropic", "answer": OK_ANS},
                {"id": "second", "state": "failed", "family": "xai", "error": "timeout"},
                {"id": "retry", "state": "failed", "family": "xai", "error": "timeout"},
            ])
            review = partial(
                review_direct_pr, repo_slug="sovereignworks/sov-qa", pr_number=121, enrolled=ENROLLED,
                gh=StubGitHub(head_sha=SHA1, base_sha=BASE0, patches=[dict(PROT_PATCH[0], filename="sov_qa/author.py")]),
                agent=agent, author_family="openai", alias=None, ledger_path=path,
                mirror_root=Path(td) / "absent", task_key="qa-121", retry_backoff_s=0.0,
            )
            review(candidate_families=("anthropic",))
            held = review(candidate_families=("anthropic", "xai"))
            self.assertEqual(held["reason"], "reviewer_infra_failure")
            seats = json.loads(path.read_text())["qa-121"]["seat_recovery"]["seats"]
            self.assertEqual(seats["0"]["verdict_seat"]["call_id"], "first")
            self.assertEqual(seats["1"]["attempts"], 2)
            self.assertEqual(seats["1"]["tried_families"], ["xai"])
            self.assertEqual(seats["1"]["same_family_retries"], 1)
            self.assertEqual(seats["1"]["fallback_attempts"], 0)
            self.assertEqual(seats["1"]["call_id"], "retry")
            self.assertEqual(review(candidate_families=("anthropic", "xai"))["reason"], "awaiting_architect_decision")
            self.assertEqual(len(agent.dispatches), 3)

    def test_pr105_replay_timeout_with_dissent_backoff_fallback_and_exhaustion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nm, sleeps = Path(td) / "no-m", []
            gh = StubGitHub(head_sha=SHA1, base_sha=BASE0, patches=PROT_PATCH, reviews=[{"commit_id": SHA1, "user": {"login": "markcromwell"}, "state": "APPROVED"}])
            # 1. #105 replay: Seat 1 (openai) CHANGES_REQUESTED persisted; Seat 2 (meta) times out -> 1 backoff retry -> 1 fallback (xai) -> dissent preserved!
            ag = QueuedAgent([{"id": "c-o1", "state": "done", "family": "openai", "answer": REJ_ANS}, {"id": "c-m1", "state": "failed", "family": "meta", "error": "timeout"}, {"id": "c-m2", "state": "failed", "family": "meta", "error": "timeout"}, {"id": "c-x1", "state": "done", "family": "xai", "answer": OK_ANS}])
            r1 = _run_rev(gh, ag, Path(td) / "l1.json", nm, "qa-105", retry_backoff_s=1.5, sleep_fn=sleeps.append)
            self.assertEqual((r1["approved"], r1["reviewer_families"], sleeps, len(ag.dispatches), [d["select"].get("family") for d in ag.dispatches]), (False, ["openai", "xai"], [1.5], 4, [None, "meta", "meta", "xai"]))
            # 2. Unhealthy primary skips same-family retry straight to 1 fallback; exhausted fallback emits one owner decision preserving Seat 1 dissent!
            l2, ag2 = Path(td) / "l2.json", QueuedAgent([{"id": "c-o2", "state": "done", "family": "openai", "answer": REJ_ANS}, {"id": "c-x2", "state": "failed", "family": "xai", "error": "timeout"}], unhealthy={"meta"})
            r_exh, r_post = _run_rev(gh, ag2, l2, nm, "qa-105-exh", retry_backoff_s=0.0), _run_rev(gh, ag2, l2, nm, "qa-105-exh", retry_backoff_s=0.0)
            self.assertEqual((r_exh["reason"], r_exh["stop_automatic_calls"], r_exh["next_owner"], len(ag2.dispatches), [d["select"].get("family") for d in ag2.dispatches], r_post["reason"]), ("reviewer_infra_failure", True, "architect", 2, [None, "xai"], "awaiting_architect_decision"))
            self.assertTrue(any("Missing check" in f for f in r_exh["architect_decision"]["findings"]))
            # 3. Routing fault after completed dissent preserves dissent and blocks retry approval on same SHA
            l3, ag_rf = Path(td) / "l3.json", QueuedAgent([{"id": "c-o3", "state": "done", "family": "openai", "answer": REJ_ANS}, {"id": "c-dup", "state": "done", "family": "openai", "answer": OK_ANS}])
            ag_retry = QueuedAgent([{"id": "c-a1", "state": "done", "family": "openai", "answer": OK_ANS}, {"id": "c-a2", "state": "done", "family": "meta", "answer": OK_ANS}])
            r_rf, r_rf2 = _run_rev(gh, ag_rf, l3, nm, "qa-rf"), _run_rev(gh, ag_retry, l3, nm, "qa-rf")
            self.assertEqual((r_rf["approved"], r_rf["stop_automatic_calls"], r_rf["architect_decision"]["reason"], r_rf2["approved"], r_rf2["reason"], len(ag_retry.dispatches)), (False, True, "seat_routing_fault_with_dissent", False, "awaiting_architect_decision", 0))

    def test_call_id_reconciliation_restart_late_result_and_stale_head_hold(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nm, lp, lp2 = Path(td) / "no-m", Path(td) / "rec.json", Path(td) / "late.json"
            gh = StubGitHub(head_sha=SHA1, base_sha=BASE0, patches=PROT_PATCH, reviews=[{"commit_id": SHA1, "user": {"login": "markcromwell"}, "state": "APPROVED"}])
            ag = QueuedAgent([{"id": "c-o1", "state": "done", "family": "openai", "answer": OK_ANS}, TimeoutError("agent_call_timeout:call-meta-77")], get_calls={"call-meta-77": [{"id": "call-meta-77", "state": "running"}, {"id": "call-meta-77", "state": "done", "family": "meta", "answer": OK_ANS}]})
            r_wait1, r_wait2 = _run_rev(gh, ag, lp, nm, "qa-rec"), _run_rev(gh, ag, lp, nm, "qa-rec")
            gh_stale = StubGitHub(head_sha=SHA2, base_sha=BASE0, patches=PROT_PATCH, reviews=[{"commit_id": SHA2, "user": {"login": "markcromwell"}, "state": "APPROVED"}])
            r_stale = _run_rev(gh_stale, ag, lp, nm, "qa-rec")
            self.assertEqual((r_wait1["reason"], r_wait1["pending_call_ids"], r_wait2["reason"], len(ag.dispatches), r_stale["reason"]), ("seat_pending_reconciliation", ["call-meta-77"], "seat_pending_reconciliation", 2, "stale_head_during_seat_recovery"))
            ag_late = QueuedAgent([{"id": "c-o2", "state": "done", "family": "openai", "answer": OK_ANS}, TimeoutError("agent_call_timeout:call-meta-88")], get_calls={"call-meta-88": [{"id": "call-meta-88", "state": "done", "family": "meta", "answer": OK_ANS}]})
            _run_rev(gh, ag_late, lp2, nm, "qa-late")
            r_done = _run_rev(gh, ag_late, lp2, nm, "qa-late")
            self.assertEqual((r_done["approved"], r_done["reviewer_families"], len(ag_late.dispatches), ag_late.reconciles), (True, ["openai", "meta"], 2, ["call-meta-88"]))
            # 3. Real AgentClient: /v1/capacity health, HTTP 503 poll keeps call_id without duplicate POST, and mid-poll crash adopts persisted call_id
            posts, polls = [0], [0]
            def _agent_srv(path: str, _auth: str) -> tuple[int, dict[str, Any]]:
                if path == "/v1/capacity":
                    return 200, {"ok": True, "lanes": {"l1": {"family": "openai", "allowed_roles": ["review"], "workers": 1, "paused_until": None}, "l2": {"family": "meta", "allowed_roles": ["review"], "workers": 1, "paused_until": 9e12}}}
                if path == "/v1/calls":
                    posts[0] += 1
                    return 200, {"id": "call-http-503", "state": "running", "family": "openai"}
                polls[0] += 1
                return (503, {"error": "transient"}) if polls[0] == 1 else (200, {"id": "call-http-503", "state": "done", "family": "openai", "answer": OK_ANS})
            gh1 = StubGitHub(head_sha=SHA1, base_sha=BASE0, patches=[{"filename": "app.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}])
            with json_server(_agent_srv) as base_url, mock.patch("sov_qa.http_util.time.sleep"):
                cli, lp3 = AgentClient("tok", base_url=base_url), Path(td) / "http503.json"
                self.assertEqual((cli.is_family_healthy("openai"), cli.is_family_healthy("meta"), cli.is_family_healthy("xai")), (True, False, False))
                r_p1, r_p2 = _run_rev(gh1, cli, lp3, nm, "qa-503"), _run_rev(gh1, cli, lp3, nm, "qa-503")
                self.assertEqual((r_p1["reason"], r_p1["pending_call_ids"], r_p2["approved"], posts[0]), ("seat_pending_reconciliation", ["call-http-503"], True, 1))
            lp4 = Path(td) / "crash.json"
            ag_cr = QueuedAgent([("call-crash-42", RuntimeError("sigterm_during_poll"))], get_calls={"call-crash-42": [{"id": "call-crash-42", "state": "done", "family": "openai", "answer": OK_ANS}]})  # type: ignore[list-item]
            with self.assertRaises(RuntimeError):
                _run_rev(gh1, ag_cr, lp4, nm, "qa-crash")
            r_cr = _run_rev(gh1, ag_cr, lp4, nm, "qa-crash")
            self.assertEqual((r_cr["approved"], len(ag_cr.dispatches), ag_cr.reconciles), (True, 1, ["call-crash-42"]))

    def test_stale_approval_ci_rerun_dedup_active_revoked_and_real_test_failure(self) -> None:
        from sov_qa.approval_gate import POLICY_CHECK_NAME, format_policy_gate_summary

        target = RoutinePRTarget(repo="sovereignworks/sov-qa", pr_number=105, required_ci_checks=("gate-guard", "test"))
        pg_chk = {
            "id": 3, "name": POLICY_CHECK_NAME, "app_id": target.review_app_id,
            "status": "completed", "conclusion": "success", "completed_at": "2026-12-16T06:07:00Z",
            "output_summary": format_policy_gate_summary(policy_class="C", head_sha=SHA1, base_sha=BASE0, digest="d" * 64, reason="verified", approved_by="sovworks_architect+hq"),
        }
        base_failed = [{"id": 1, "name": "gate-guard", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T06:06:10Z"}, {"id": 2, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T06:06:15Z"}]
        failed_checks = {SHA1: [*base_failed, pg_chk]}
        no_pg_checks = {SHA1: list(base_failed)}
        stale_jobs = [{"name": "gate-guard", "conclusion": "failure", "completed_at": "2026-12-16T06:06:10Z", "steps": [{"name": "Run gate-guard", "conclusion": "failure"}]}, {"name": "test", "conclusion": "failure", "completed_at": "2026-12-16T06:06:15Z", "steps": [{"name": "Require gate-guard pass on pull_request", "conclusion": "failure"}]}]
        with tempfile.TemporaryDirectory() as td, mock.patch("sov_qa.routine_pr.evaluate_v3_policy_gate", return_value=VERDICT) as evaluate:
            sd = Path(td)
            def _ci_gh(rid: int, jobs: list[dict[str, Any]], *, st: str = "completed", conc: str | None = "failure", err: Exception | None = None, checks: dict[str, Any] | None = None) -> StubGitHub:
                return StubGitHub(head_sha=SHA1, base_sha=BASE0, patches=PROT_PATCH, checks_by_sha=checks if checks is not None else failed_checks, workflow_runs=[{"id": rid, "status": st, "conclusion": conc}], workflow_jobs=jobs, rerun_error=err)
            gh_act, gh_ok, gh_rev = _ci_gh(100, stale_jobs, st="in_progress", conc=None), _ci_gh(101, stale_jobs), _ci_gh(102, stale_jobs)
            gh_real = _ci_gh(103, [stale_jobs[0], {"name": "test", "conclusion": "failure", "completed_at": "2026-12-16T06:06:15Z", "steps": [{"name": "Run unittest", "conclusion": "failure"}]}])
            # Without a verified sov-qa/policy-gate check, stale CI MUST NOT rerun (fail closed).
            gh_nopg = _ci_gh(107, stale_jobs, checks=no_pg_checks)
            r_nopg = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_nopg, gh_merge=gh_nopg, state_dir=None)  # type: ignore[arg-type]
            self.assertEqual((r_nopg["action"], gh_nopg.reruns), ("ci_failed_routed", []))
            r_act = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_act, gh_merge=gh_act, state_dir=sd)  # type: ignore[arg-type]
            r_re1 = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, state_dir=sd)  # type: ignore[arg-type]
            r_re2 = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, state_dir=sd)  # type: ignore[arg-type]
            evaluate.return_value = dict(VERDICT, ok=False, reason="revoked", approved_by="")
            r_rev = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_rev, gh_merge=gh_rev, state_dir=None)  # type: ignore[arg-type]
            evaluate.return_value = VERDICT
            r_real = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_real, gh_merge=gh_real, state_dir=None)  # type: ignore[arg-type]
            self.assertEqual((r_act["reason"], gh_act.reruns, r_re1["action"], gh_ok.reruns, r_re2["action"], r_rev["action"], gh_rev.reruns, r_real["action"], gh_real.reruns), ("ci_run_active", [], "ci_rerun_triggered", [101], "ci_failed_routed", "held", [], "ci_failed_routed", []))
            gh_403 = _ci_gh(104, stale_jobs, err=HttpClientError(403, "actions_write_required"))
            r_403 = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_403, gh_merge=gh_403, state_dir=None)  # type: ignore[arg-type]
            ok_checks = {SHA1: [{"id": 1, "name": "gate-guard", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"}, {"id": 2, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"}]}
            gh_pend = StubGitHub(head_sha=SHA1, patches=PROT_PATCH, checks_by_sha=ok_checks)
            r_pend = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_pend, gh_merge=gh_pend, review_runner=lambda *_a, **_kw: {"returncode": 2, "result": {"reason": "seat_pending_reconciliation", "pending_call_ids": ["c-77"]}}, state_dir=None)  # type: ignore[arg-type]
            self.assertEqual((r_403["action"], r_403["reason"], r_pend["action"], r_pend["reason"], r_pend["pending_call_ids"]), ("held", "ci_rerun_refused:403", "waiting", "seat_pending_reconciliation", ["c-77"]))
            # Non-approval gate-guard step failure (e.g. checkout) must NOT rerun; distinct run_id on same SHA MUST rerun
            gh_chk = _ci_gh(105, [{"name": "gate-guard", "conclusion": "failure", "completed_at": "2026-12-16T06:06:10Z", "steps": [{"name": "Run actions/checkout@v4", "conclusion": "failure"}]}, stale_jobs[1]])
            gh_run2 = _ci_gh(106, [{"name": "gate-guard", "conclusion": "failure", "completed_at": "2026-12-16T06:06:10Z", "steps": [{"name": "Trusted-baseline gate tamper & exact-head approval guard", "conclusion": "failure"}]}, stale_jobs[1]])
            r_chk = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_chk, gh_merge=gh_chk, state_dir=None)  # type: ignore[arg-type]
            r_run2 = reconcile_routine_pr(target, agile=mock.Mock(), enrolled=ENROLLED, gh_read=gh_run2, gh_merge=gh_run2, state_dir=sd)  # type: ignore[arg-type]
            self.assertEqual((r_chk["action"], gh_chk.reruns, r_run2["action"], gh_run2.reruns), ("ci_failed_routed", [], "ci_rerun_triggered", [106]))
