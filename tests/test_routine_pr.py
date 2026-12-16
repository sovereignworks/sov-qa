"""Unit & integration tests for scoped routine PR review & merge reconciliation (no auto-deploy)."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.review_direct import review_direct_pr
from sov_qa.routine_pr import (
    SOVWORKS_REVIEWER_APP_ID,
    RoutinePRTarget,
    default_review_runner,
    reconcile_routine_pr,
)
from sov_qa.ship import GITHUB_ACTIONS_APP_ID
from tests._fixtures import StaticAgent
from tests._fixtures import StubGitHub as _FakeGH

SHA1 = "1" * 40
SHA2 = "2" * 40
MERGE_SHA = "a" * 40
ENROLLED = {"owner": "sovereignworks", "direct_review_repos": ("sov-agile", "sov-control", "sov-qa")}


def _ci_check(name: str, conclusion: str = "success", *, status: str = "completed", app_id: int = GITHUB_ACTIONS_APP_ID, cid: int = 10) -> dict[str, Any]:
    return {"id": cid, "name": name, "app_id": app_id, "status": status, "conclusion": conclusion, "completed_at": "2026-12-15T11:00:00Z"}


def _rev_check(conclusion: str = "success", *, status: str = "completed", app_id: int = SOVWORKS_REVIEWER_APP_ID, cid: int = 20, summary: str = "") -> dict[str, Any]:
    return {"id": cid, "name": REVIEW_CHECK_NAME, "app_id": app_id, "status": status, "conclusion": conclusion, "completed_at": "2026-12-15T11:01:00Z", "output_summary": summary}


class TestRoutinePRReconciler(unittest.TestCase):
    def test_routine_pr_waits_ci_triggers_review_merges_and_reconciles_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # GitHub reports mergeable_state="blocked" while required sov-qa/review check is missing
            gh = _FakeGH(mergeable_state="blocked", checks_by_sha={SHA1: [_ci_check("test-pg17", "", status="in_progress")]})
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test-pg17",))
            review_calls: list[tuple[str, int, str]] = []

            def _runner(repo: str, pr_num: int, fam: str) -> dict[str, Any]:
                review_calls.append((repo, pr_num, fam))
                gh.checks_by_sha[SHA1].append(_rev_check("success"))
                gh.mergeable_state = "clean"
                return {"returncode": 0}

            r1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td))
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["action"], "waiting")
            self.assertEqual(review_calls, [])
            self.assertEqual(gh.merge_calls, [])

            gh.checks_by_sha[SHA1] = [_ci_check("test-pg17", "success")]
            r2 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td))
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["action"], "merged")
            self.assertTrue(r2["merged"])
            self.assertTrue(r2["deploy_skipped"])
            self.assertEqual(r2["merge_sha"], MERGE_SHA)
            self.assertEqual(review_calls, [("sovereignworks/sov-agile", 24, "google")])
            self.assertEqual(gh.merge_calls, [("sovereignworks", "sov-agile", 24, SHA1, "squash")])

            r3 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td))
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["action"], "already_merged")
            self.assertTrue(r3["merged"])
            self.assertTrue(r3["deploy_skipped"])
            self.assertEqual(len(gh.merge_calls), 1)
            self.assertEqual(len(review_calls), 1)

    def test_protected_paths_hold_without_exact_head_human_approval_and_reevaluate_on_new_sha(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh = _FakeGH(
                patches=[{"filename": "sov_budget.toml", "patch": "@@ -1 +1 @@"}, {"filename": "tach.toml", "patch": "@@ -1 +1 @@"}],
                checks_by_sha={SHA1: [_ci_check("test", "success")]},
            )
            target = RoutinePRTarget(repo="sovereignworks/sov-control", pr_number=16, required_ci_checks=("test",))
            review_calls: list[int] = []

            def _runner(repo: str, pr_num: int, fam: str) -> dict[str, Any]:
                del repo, fam
                review_calls.append(pr_num)
                gh.checks_by_sha[gh.head_sha].append(_rev_check("success"))
                return {"returncode": 0}

            r_hold = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td))
            self.assertFalse(r_hold["ok"])
            self.assertEqual(r_hold["action"], "held")
            self.assertEqual(r_hold["reason"], "protected_path_requires_exact_head_human_approval")
            self.assertEqual(r_hold["protected_files"], ["sov_budget.toml", "tach.toml"])
            self.assertEqual(review_calls, [])

            # Approval on SHA1 is NOT valid after push to SHA2
            gh.reviews = [{"commit_id": SHA1, "user": {"login": "markcromwell"}, "state": "APPROVED"}]
            gh.head_sha = SHA2
            gh.checks_by_sha[SHA2] = [_ci_check("test", "success")]
            r_stale = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td))
            self.assertFalse(r_stale["ok"])
            self.assertEqual(r_stale["action"], "held")
            self.assertTrue(r_stale["revision_changed"])
            self.assertEqual(review_calls, [])

            # Exact-head approval on SHA2 unblocks independent review and merge (control: preserved approval merges)
            gh.reviews.append({"commit_id": SHA2, "user": {"login": "markcromwell"}, "state": "APPROVED"})
            r_ok = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td))
            self.assertTrue(r_ok["ok"])
            self.assertEqual(r_ok["action"], "merged")
            self.assertEqual(r_ok["human_approved_by"], "markcromwell")
            self.assertEqual(review_calls, [16])

            # Failure case: human approval withdrawn during review -> blocks final merge/queue write and clears approver!
            gh_wd = _FakeGH(
                patches=[{"filename": "tach.toml", "patch": "@@ -1 +1 @@"}],
                reviews=[{"commit_id": SHA1, "user": {"login": "markcromwell"}, "state": "APPROVED"}],
                checks_by_sha={SHA1: [_ci_check("test", "success")]},
            )

            def _withdraw_runner(_r: str, _p: int, _f: str) -> dict[str, Any]:
                gh_wd.reviews.clear()
                gh_wd.checks_by_sha[SHA1].append(_rev_check("success"))
                return {"returncode": 0}

            r_wd = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_wd, gh_merge=gh_wd, review_runner=_withdraw_runner, state_dir=None)
            self.assertEqual((r_wd["ok"], r_wd["action"], r_wd["reason"], r_wd["merged"], r_wd.get("human_approved_by"), gh_wd.merge_calls), (False, "held", "protected_path_requires_exact_head_human_approval", False, "", []))

    def test_changes_requested_routes_once_and_new_revision_reevaluates_to_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success")]})
            target = RoutinePRTarget(repo="sovereignworks/sov-control", pr_number=16, required_ci_checks=("test",), engineering_owner="neon")
            routed: list[dict[str, Any]] = []

            def _runner(repo: str, pr_num: int, fam: str) -> dict[str, Any]:
                del repo, pr_num, fam
                verdict = "action_required" if gh.head_sha == SHA1 else "success"
                gh.checks_by_sha[gh.head_sha].append(_rev_check(verdict, summary="Fix crash recovery"))
                return {"returncode": 0 if verdict == "success" else 1}

            r1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, failure_router=routed.append, state_dir=Path(td))
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["action"], "changes_requested_routed")
            self.assertTrue(r1["routed"])
            self.assertEqual(len(routed), 1)
            self.assertEqual(routed[0]["engineering_owner"], "neon")

            # Repeated tick on same SHA does not re-spam engineer
            r2 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, failure_router=routed.append, state_dir=Path(td))
            self.assertFalse(r2["routed"])
            self.assertEqual(len(routed), 1)

            # Engineer pushes SHA2 -> re-evaluated cleanly and merged
            gh.head_sha = SHA2
            gh.checks_by_sha[SHA2] = [_ci_check("test", "success")]
            r3 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, failure_router=routed.append, state_dir=Path(td))
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["action"], "merged")
            self.assertTrue(r3["revision_changed"])
            self.assertEqual(r3["head_sha"], SHA2)

    def test_ci_failure_routes_to_engineer_without_running_review(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "failure")]})
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test",))
            routed: list[dict[str, Any]] = []
            called: list[int] = []
            res = reconcile_routine_pr(
                target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh,
                review_runner=lambda r, p, f: (called.append(p), {})[1],
                failure_router=routed.append, state_dir=Path(td),
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["action"], "ci_failed_routed")
            self.assertEqual(called, [])
            self.assertEqual(len(routed), 1)

    def test_spoofed_checks_hold_labels_wrong_base_and_unenrolled_repo_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Spoofed CI and review app_ids
            gh_spoof = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success", app_id=999), _rev_check("success", app_id=888)]})
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test",))
            r_spoof = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_spoof, gh_merge=gh_spoof, dry_run=True, state_dir=Path(td))
            self.assertEqual(r_spoof["action"], "waiting")
            self.assertEqual(gh_spoof.merge_calls, [])

            # Hold label
            gh_hold = _FakeGH(labels=[{"name": "production-rollout"}], checks_by_sha={SHA1: [_ci_check("test", "success"), _rev_check("success")]})
            r_hold = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_hold, gh_merge=gh_hold, state_dir=Path(td))
            self.assertFalse(r_hold["ok"])
            self.assertEqual(r_hold["action"], "held")
            self.assertIn("hold_label_present", r_hold["reason"])

            # Wrong base branch
            gh_base = _FakeGH(base_ref="release", checks_by_sha={SHA1: [_ci_check("test", "success"), _rev_check("success")]})
            r_base = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_base, gh_merge=gh_base, state_dir=Path(td))
            self.assertFalse(r_base["ok"])
            self.assertIn("base_ref_mismatch", r_base["reason"])

            # Unenrolled repo rejected outright
            bad_target = RoutinePRTarget(repo="sovereignworks/unrelated-repo", pr_number=1, required_ci_checks=("test",))
            with self.assertRaises(PermissionError):
                reconcile_routine_pr(bad_target, enrolled=ENROLLED, gh_read=gh_base, gh_merge=gh_base, state_dir=Path(td))

    def test_merge_conflict_and_head_sha_race_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh_dirty = _FakeGH(mergeable=False, mergeable_state="dirty", checks_by_sha={SHA1: [_ci_check("test", "success"), _rev_check("success")]})
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test",))
            routed: list[dict[str, Any]] = []
            r_dirty = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_dirty, gh_merge=gh_dirty, failure_router=routed.append, state_dir=Path(td))
            self.assertFalse(r_dirty["ok"])
            self.assertEqual(r_dirty["action"], "conflict_routed")
            self.assertEqual(len(routed), 1)
            self.assertEqual(gh_dirty.merge_calls, [])

            # Head SHA changes mid-review -> waits, never merges stale SHA
            gh_race = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success")]})

            def _racy_runner(repo: str, pr_num: int, fam: str) -> dict[str, Any]:
                del repo, pr_num, fam
                gh_race.head_sha = SHA2
                return {"returncode": 0}

            r_race = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_race, gh_merge=gh_race, review_runner=_racy_runner, state_dir=Path(td))
            self.assertTrue(r_race["ok"])
            self.assertEqual(r_race["action"], "waiting")
            self.assertEqual(r_race["reason"], "head_sha_changed_during_review")
            self.assertEqual(gh_race.merge_calls, [])

            # Branch turns behind/dirty during review -> refreshed mergeability check blocks merge/queue write!
            for late_state, want_action in (("behind", "behind_routed"), ("dirty", "conflict_routed")):
                gh_late = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success")]})
                late_routed: list[dict[str, Any]] = []

                def _late_runner(_r: str, _p: int, _f: str, *, _gh: _FakeGH = gh_late, _st: str = late_state) -> dict[str, Any]:
                    _gh.mergeable_state = _st
                    _gh.checks_by_sha[SHA1].append(_rev_check("success"))
                    return {"returncode": 0}

                r_late = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_late, gh_merge=gh_late, review_runner=_late_runner, failure_router=late_routed.append, state_dir=None)
                self.assertEqual((r_late["ok"], r_late["action"], r_late["merged"], gh_late.merge_calls, len(late_routed)), (False, want_action, False, [], 1), late_state)

    def test_dry_run_no_router_dedupe_terminal_ci_and_runner_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("tests", "lint"))
            gh = _FakeGH(checks_by_sha={SHA1: [_ci_check("tests", "failure"), _ci_check("lint", "success")]})
            routed: list[dict[str, Any]] = []
            # Dry run and router=None must NOT record routed=True or suppress later live routing.
            r_dry = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, failure_router=routed.append, state_dir=sd, dry_run=True)
            r_none = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, failure_router=None, state_dir=sd)
            self.assertFalse(r_dry["routed"])
            self.assertFalse(r_none["routed"])
            self.assertEqual(routed, [])
            # Live run delivers once; changing failing check name on same SHA deduplicates under ci_failed.
            r_live1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, failure_router=routed.append, state_dir=sd)
            gh.checks_by_sha[SHA1] = [_ci_check("tests", "success"), _ci_check("lint", "failure")]
            r_live2 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, failure_router=routed.append, state_dir=sd)
            self.assertTrue(r_live1["routed"])
            self.assertFalse(r_live2["routed"])
            self.assertEqual(len(routed), 1)

            # Terminal non-success conclusions (skipped/neutral/stale) fail closed (never stall as waiting).
            for conc in ("skipped", "neutral", "stale"):
                gh_t = _FakeGH(head_sha=SHA2, checks_by_sha={SHA2: [_ci_check("tests", conc), _ci_check("lint", "success")]})
                rt = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_t, gh_merge=gh_t, state_dir=None)
                self.assertEqual((rt["ok"], rt["action"]), (False, "ci_failed_routed"), conc)

            # Review runner exception returns structured held dict instead of crashing.
            gh_ok = _FakeGH(head_sha=SHA2, checks_by_sha={SHA2: [_ci_check("tests", "success"), _ci_check("lint", "success")]})

            def _timeout_runner(repo: str, pr_num: int, fam: str) -> dict[str, Any]:
                del repo, pr_num, fam
                raise TimeoutError("review_timed_out")

            r_to = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, review_runner=_timeout_runner, state_dir=None)
            self.assertEqual((r_to["ok"], r_to["action"], r_to["reason"]), (False, "held", "review_runner_error:TimeoutError"))

    def test_default_review_runner_forwards_two_round_flags_and_parses_json(self) -> None:
        payload = {"ok": True, "approved": False, "reason": "round_2_needs_more_work", "stop_automatic_calls": True, "escalate_to_architect": True}
        seen_cmd: list[list[str]] = []

        def fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmd.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 1, stdout="diag log line\n" + json.dumps(payload), stderr="")

        with mock.patch("sov_qa.routine_pr.subprocess.run", side_effect=fake_run):
            out = default_review_runner()("sovereignworks/sov-agile", 24, "google", task_key="task-routine-24", expected_head_sha=SHA1, review_profile="synthetic_prototype")
        for tok in ("--task-key", "task-routine-24", "--expected-head-sha", SHA1, "--review-profile", "synthetic_prototype"):
            self.assertIn(tok, seen_cmd[0])
        self.assertEqual(out["result"], payload)

    def test_joint_routine_pr_and_two_round_review_stop_propagation_blocks_redispatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd, ledger, no_mirror = Path(td) / "state", Path(td) / "ledger.json", Path(td) / "no-m"
            patch = [{"filename": "src/app.py", "status": "modified", "patch": "@@ -10,2 +10,3 @@\n+x = 1\n"}]
            gh = _FakeGH(head_sha=SHA1, patches=patch, compare_files=patch, checks_by_sha={SHA1: [_ci_check("test", "success")]})
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test",), task_key="task-joint-24")
            answers = [
                {"verdict": "CHANGES_REQUESTED", "summary": "R1 bug", "findings": [{"severity": "high", "issue": "Missing null guard", "evidence": "src/app.py:10"}]},
                {"verdict": "CHANGES_REQUESTED", "summary": "R2 bug", "findings": [{"severity": "high", "issue": "Edge case still crashes", "evidence": "src/app.py:10"}]},
            ]
            agent = StaticAgent(answers[0])
            runner_calls: list[dict[str, Any]] = []
            routed: list[dict[str, Any]] = []

            def _joint_runner(repo: str, pr_num: int, fam: str, *, task_key: str | None = None, expected_head_sha: str | None = None, review_profile: str = "standard") -> dict[str, Any]:
                agent.answer_payload = answers[len(runner_calls)]
                runner_calls.append({"repo": repo, "pr": pr_num, "task_key": task_key, "head": expected_head_sha, "profile": review_profile})
                res = review_direct_pr(repo_slug=repo, pr_number=pr_num, enrolled=ENROLLED, gh=gh, agent=agent, author_family=fam, ledger_path=ledger, mirror_root=no_mirror, task_key=task_key, review_profile=review_profile, expected_head_sha=expected_head_sha)  # type: ignore[arg-type]
                gh.checks_by_sha.setdefault(gh.head_sha, []).append(_rev_check("success" if res.get("approved") else "action_required", cid=30 + len(runner_calls)))
                return {"returncode": 0 if res.get("approved") else 1, "result": res}

            # Round 1 rejects -> routes once to engineer.
            r1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=routed.append, state_dir=sd)
            self.assertEqual((r1["action"], r1["routed"], len(runner_calls), runner_calls[0]["task_key"], runner_calls[0]["head"]), ("changes_requested_routed", True, 1, "task-joint-24", SHA1))

            # Round 2 on SHA2 rejects -> review_direct_pr stops + escalates to architect; dry_run/router=None must not poison routing.
            gh.head_sha = SHA2
            gh.checks_by_sha[SHA2] = [_ci_check("test", "success")]
            r2_none = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=None, state_dir=sd)
            self.assertEqual((r2_none["action"], r2_none["next_owner"], r2_none["stop_automatic_calls"], r2_none["escalate_to_architect"], r2_none["routed"], len(runner_calls)), ("architect_decision_routed", "architect", True, True, False, 2))
            # Dry-run on persisted hold does not call router or runner; live call delivers architect decision once and never re-dispatches!
            r2_dry = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=routed.append, state_dir=sd, dry_run=True)
            r2_live = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=routed.append, state_dir=sd)
            gh.head_sha = "3" * 40
            gh.checks_by_sha[gh.head_sha] = [_ci_check("test", "success")]
            r3_hold = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=routed.append, state_dir=sd)
            self.assertEqual((r2_dry["routed"], r2_live["routed"], r3_hold["action"], r3_hold["routed"], len(runner_calls), len(agent.prompts), len(routed), routed[-1]["next_owner"]), (False, True, "architect_decision_routed", False, 2, 2, 2, "architect"))


if __name__ == "__main__":
    unittest.main()
