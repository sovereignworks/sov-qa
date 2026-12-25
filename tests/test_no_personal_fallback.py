"""Regression tests proving personal-approval fallbacks to Mark are removed across all 3 QA gates."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from sov_qa import ast_metrics, review_direct, routine_pr
from tests import test_routine_pr as fx


def _make_git_change(root: Path, rel_path: str) -> None:
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    for args in (
        ("init", "-q", "--template="),
        ("commit", "-qm", "base", "--allow-empty"),
    ):
        subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", "-c", "core.hooksPath=/dev/null", *args],
            cwd=root, check=True, env=env, timeout=10,
        )
    (root / rel_path).write_text("fixture = true\n", encoding="utf-8")
    for args in (("add", rel_path), ("commit", "-qm", "fixture")):
        subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", "-c", "core.hooksPath=/dev/null", *args],
            cwd=root, check=True, env=env, timeout=10,
        )


class TestNoPersonalApprovalFallback(unittest.TestCase):
    def _run_all_three_gates(self, rel_path: str, reviewer: str) -> tuple[dict, dict | None, dict, int, int]:
        repo = "sovereignworks/sov-control"
        reviews = [{"user": {"login": reviewer}, "state": "APPROVED", "commit_id": fx.SHA1}] if reviewer else []
        patches = [{"filename": rel_path, "patch": "@@ -0,0 +1 @@\n+fixture = true"}]

        def _gh():
            return fx._FakeGH(
                patches=patches, reviews=reviews, head_repo=repo, base_repo=repo,
                checks_by_sha={fx.SHA1: [fx._ci_check("test", "success")]},
            )

        direct = _gh()
        denial, _ = review_direct._check_direct_tamper_gate(
            direct, "sovereignworks", "sov-control", direct.get_pr("", "", 16), fx.SHA1, patches, None,
        )
        sched_gh = _gh()
        review_calls: list[int] = []

        def _independent(*_a, **_kw):
            review_calls.append(1)
            sched_gh.checks_by_sha[fx.SHA1].append(fx._rev_check("success"))
            return {"returncode": 0}

        with tempfile.TemporaryDirectory() as state_dir, tempfile.TemporaryDirectory() as git_dir:
            _make_git_change(Path(git_dir), rel_path)
            git_res = ast_metrics.check_gate_tamper(Path(git_dir), "HEAD^", human_approved_by=reviewer)
            sched_res = routine_pr.reconcile_routine_pr(
                routine_pr.RoutinePRTarget(repo=repo, pr_number=16, required_ci_checks=("test",)),
                enrolled=fx.ENROLLED, gh_read=sched_gh, gh_merge=sched_gh,
                review_runner=_independent, state_dir=Path(state_dir),
            )
        return git_res, denial, sched_res, len(review_calls), len(sched_gh.merge_calls)

    def test_ordinary_pr_passes_all_three_gates_and_merges(self) -> None:
        git_res, denial, sched_res, reviews, merges = self._run_all_three_gates("app.py", "")
        self.assertTrue(git_res["ok"])
        self.assertIsNone(denial)
        self.assertTrue(sched_res["merged"])
        self.assertEqual((reviews, merges), (1, 1))

    def test_protected_negative_control_is_operator_fault_never_mark_wait_or_pass(self) -> None:
        # Without Mark's exact-head GitHub approval (empty or non-Mark user), all 3 gates fail closed as operator fault.
        for reviewer in ("", "someone-else"):
            git_res, denial, sched_res, reviews, merges = self._run_all_three_gates("tach.toml", reviewer)
            self.assertFalse(git_res["ok"])
            self.assertTrue(git_res.get("operator_fault"))
            self.assertEqual(git_res["reason"], "policy_v3_verdict_required")
            self.assertNotIn("human_approval", git_res["reason"])

            self.assertIsNotNone(denial)
            assert denial is not None
            self.assertTrue(denial.get("operator_fault"))
            self.assertEqual(denial["reason"], "policy_v3_client_required")
            self.assertNotIn("human_approval", denial["reason"])

            self.assertEqual((sched_res["ok"], sched_res["action"], reviews, merges), (False, "held", 0, 0))
            self.assertTrue(sched_res.get("operator_fault"))
            self.assertEqual(sched_res["reason"], "policy_v3_client_required")
            self.assertNotIn("human_approval", sched_res["reason"])

        # Caller-supplied name string in ast_metrics NEVER authorizes a protected edit.
        with tempfile.TemporaryDirectory() as git_dir:
            _make_git_change(Path(git_dir), "tach.toml")
            git_str = ast_metrics.check_gate_tamper(Path(git_dir), "HEAD^", human_approved_by="markcromwell")
            self.assertFalse(git_str["ok"])
            self.assertEqual(git_str["reason"], "policy_v3_verdict_required")

    def test_emergency_owner_path_only_when_policy_unreachable_and_exact_head(self) -> None:
        from unittest import mock

        from sov_qa.http_util import HttpClientError

        repo = "sovereignworks/sov-control"
        patches = [{"filename": "tach.toml", "patch": "@@ -0,0 +1 @@\n+fixture = true"}]
        mark_exact = [{"user": {"login": "markcromwell"}, "state": "APPROVED", "commit_id": fx.SHA1}]
        mark_stale = [{"user": {"login": "markcromwell"}, "state": "APPROVED", "commit_id": "a" * 40}]
        other_exact = [{"user": {"login": "alice"}, "state": "APPROVED", "commit_id": fx.SHA1}]

        def _make_gh(reviews: list[dict]) -> fx._FakeGH:
            return fx._FakeGH(
                patches=patches, reviews=reviews, head_repo=repo, base_repo=repo,
                checks_by_sha={fx.SHA1: [fx._ci_check("test", "success")]},
            )

        # 1. Policy service unreachable (HttpClientError) + Mark exact-head -> allowed, marked emergency, reported to HQ.
        reports: list[dict] = []
        gh_ok = _make_gh(mark_exact)
        with tempfile.TemporaryDirectory() as sd, mock.patch.object(routine_pr, "evaluate_v3_policy_gate", side_effect=HttpClientError(503, "down")):
            res_em = routine_pr.reconcile_routine_pr(
                routine_pr.RoutinePRTarget(repo=repo, pr_number=16, required_ci_checks=("test",)),
                enrolled=fx.ENROLLED, agile=mock.Mock(), gh_read=gh_ok, gh_merge=gh_ok,
                review_runner=lambda *_a, **_kw: (gh_ok.checks_by_sha[fx.SHA1].append(fx._rev_check("success")), {"returncode": 0})[1],
                failure_router=reports.append, state_dir=Path(sd),
            )
        self.assertTrue(res_em["merged"])
        self.assertTrue(res_em.get("emergency"))
        self.assertEqual(res_em["human_approved_by"], "emergency:markcromwell")
        self.assertEqual(len(reports), 1)
        self.assertEqual((reports[0]["emergency"], reports[0]["notify"], reports[0]["approved_by"]), (True, "hq", "markcromwell"))

        # 2. Direct gate unreachable + Mark exact-head -> passes with Emergency check title.
        gh_dir = _make_gh(mark_exact)
        with mock.patch.object(review_direct, "evaluate_v3_policy_gate", side_effect=ConnectionError("refused")):
            denial, _ = review_direct._check_direct_tamper_gate(
                gh_dir, "sovereignworks", "sov-control", gh_dir.get_pr("", "", 16), fx.SHA1, patches, None, agile=mock.Mock(),
            )
        self.assertIsNone(denial)
        self.assertIn("Emergency", str(gh_dir.checks[-1]["title"]))

        # 3. Stale SHA or non-Mark approval NEVER triggers emergency override.
        for bad_reviews in (mark_stale, other_exact):
            gh_bad = _make_gh(bad_reviews)
            with mock.patch.object(routine_pr, "evaluate_v3_policy_gate", side_effect=TimeoutError("timeout")):
                res_bad = routine_pr.reconcile_routine_pr(
                    routine_pr.RoutinePRTarget(repo=repo, pr_number=16, required_ci_checks=("test",)),
                    enrolled=fx.ENROLLED, agile=mock.Mock(), gh_read=gh_bad, gh_merge=gh_bad, state_dir=None,
                )
            self.assertEqual((res_bad["ok"], res_bad["reason"]), (False, "policy_v3_service_unreachable"))

        # 4. Reachable policy denial NEVER falls back to emergency override even with Mark's exact-head approval.
        gh_den = _make_gh(mark_exact)
        with mock.patch.object(routine_pr, "evaluate_v3_policy_gate", return_value={"ok": False, "policy_class": "C", "reason": "policy_v3_revoked", "approved_by": ""}):
            res_den = routine_pr.reconcile_routine_pr(
                routine_pr.RoutinePRTarget(repo=repo, pr_number=16, required_ci_checks=("test",)),
                enrolled=fx.ENROLLED, agile=mock.Mock(), gh_read=gh_den, gh_merge=gh_den, state_dir=None,
            )
        self.assertEqual((res_den["ok"], res_den["reason"]), (False, "policy_v3_revoked"))

    def test_stale_ci_rerun_uses_verified_policy_app_completion_time(self) -> None:
        from unittest import mock

        from sov_qa import routine_pr as rp
        from sov_qa.approval_gate import format_policy_gate_summary
        from tests import test_routine_pr as fx

        target = rp.RoutinePRTarget(
            repo="sovereignworks/sov-control", pr_number=16, origin_author="neon", required_ci_checks=("test",)
        )
        for when, expect_reruns in (("2026-12-15T10:59:00Z", [701]), ("2026-12-15T11:01:00Z", [])):
            chk = fx._ci_check(rp.POLICY_CHECK_NAME, app_id=target.review_app_id)
            chk["output_summary"] = format_policy_gate_summary(
                policy_class="C", head_sha=fx.SHA1, base_sha="b" * 40, digest="d" * 64,
                reason="verified", approved_by="sovworks_architect+hq",
            )
            gh = fx._FakeGH(
                head_sha=fx.SHA1,
                patches=[{"filename": "tach.toml", "patch": "@@ -1 +1 @@"}],
                checks_by_sha={fx.SHA1: [fx._ci_check("test", "failure"), chk]},
                workflow_runs=[{"id": 701, "status": "completed", "conclusion": "failure"}],
                workflow_jobs=[{
                    "name": "gate-guard", "conclusion": "failure", "completed_at": when,
                    "steps": [{"name": "gate tamper", "conclusion": "failure"}],
                }],
            )
            with mock.patch.object(rp, "evaluate_v3_policy_gate", return_value=fx._policy_verdict()):
                rp.reconcile_routine_pr(
                    target, enrolled=fx.ENROLLED, gh_read=gh, gh_merge=gh, agile=mock.Mock(), state_dir=None
                )
            self.assertEqual(gh.merge_calls, [])
            self.assertEqual(gh.reruns, expect_reruns)
