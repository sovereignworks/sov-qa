"""Unit & integration tests for scoped routine PR review & merge reconciliation (no auto-deploy)."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from sov_qa import routine_pr as rp
from sov_qa.http_util import AgileClient, HttpClientError
from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.review_direct import review_direct_pr
from sov_qa.routine_pr import (
    SOVWORKS_REVIEWER_APP_ID,
    RoutinePRTarget,
    agile_architect_ci_notifier,
    default_review_runner,
    dispatch_routine_pr_event,
    load_routine_assignments,
    reconcile_routine_pr,
)
from sov_qa.ship import GITHUB_ACTIONS_APP_ID
from tests._fixtures import JsonHandler, StaticAgent, serve_http
from tests._fixtures import StubGitHub as _FakeGH

SHA1, SHA2, MERGE_SHA = "1" * 40, "2" * 40, "a" * 40
ENROLLED = {"owner": "sovereignworks", "direct_review_repos": ("sov-agile", "sov-control", "sov-qa")}


def _policy_verdict() -> dict[str, Any]:
    return {"ok": True, "policy_class": "C", "approved_by": "sovworks_architect+hq", "reason": "verified", "protected_blob_digest": "d" * 64}


def _ci_check(name: str, conclusion: str = "success", *, status: str = "completed", app_id: int = GITHUB_ACTIONS_APP_ID, cid: int = 10) -> dict[str, Any]:
    return {"id": cid, "name": name, "app_id": app_id, "status": status, "conclusion": conclusion, "completed_at": "2026-12-15T11:00:00Z"}


def _rev_check(conclusion: str = "success", *, status: str = "completed", app_id: int = SOVWORKS_REVIEWER_APP_ID, cid: int = 20, summary: str = "") -> dict[str, Any]:
    return {"id": cid, "name": REVIEW_CHECK_NAME, "app_id": app_id, "status": status, "conclusion": conclusion, "completed_at": "2026-12-15T11:01:00Z", "output_summary": summary}


class TestRoutinePRReconciler(unittest.TestCase):
    def test_routine_pr_waits_ci_triggers_review_merges_and_reconciles_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh = _FakeGH(mergeable_state="blocked", checks_by_sha={SHA1: [_ci_check("test-pg17", "", status="in_progress")]})
            target, review_calls = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test-pg17",)), []
            def _runner(repo: str, pr_num: int, fam: str) -> dict[str, Any]:
                review_calls.append((repo, pr_num, fam))
                gh.checks_by_sha[SHA1].append(_rev_check("success"))
                gh.mergeable_state = "clean"
                return {"returncode": 0}
            r1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td), mirror_root=None)
            gh.checks_by_sha[SHA1] = [_ci_check("test-pg17", "success")]
            r2 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td), mirror_root=None)
            r3 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td), mirror_root=None)
            self.assertEqual((r1["ok"], r1["action"], r2["ok"], r2["action"], r2["merged"], r2["deploy_skipped"], r2["merge_sha"], r3["ok"], r3["action"], r3["merged"], r3["deploy_skipped"], review_calls, gh.merge_calls), (True, "waiting", True, "merged", True, True, MERGE_SHA, True, "already_merged", True, True, [("sovereignworks/sov-agile", 24, "google")], [("sovereignworks", "sov-agile", 24, SHA1, "squash")]))

    def test_protected_paths_hold_without_exact_head_human_approval_and_reevaluate_on_new_sha(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh = _FakeGH(patches=[{"filename": "sov_budget.toml", "patch": "@@ -1 +1 @@"}, {"filename": "tach.toml", "patch": "@@ -1 +1 @@"}], checks_by_sha={SHA1: [_ci_check("test", "success")]})
            target = RoutinePRTarget(repo="sovereignworks/sov-control", pr_number=16, required_ci_checks=("test",))
            review_calls: list[int] = []

            def _runner(repo: str, pr_num: int, fam: str) -> dict[str, Any]:
                del repo, fam
                review_calls.append(pr_num)
                gh.checks_by_sha[gh.head_sha].append(_rev_check("success"))
                return {"returncode": 0}

            r_hold = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td), mirror_root=None)
            self.assertEqual((r_hold["ok"], r_hold["action"], r_hold["reason"], r_hold["protected_files"], review_calls), (False, "held", "policy_v3_client_required", ["sov_budget.toml", "tach.toml"], []))
            # Personal approval on SHA1 or SHA2 without Agile policy client still holds (never passes or waits on Mark).
            gh.reviews = [{"commit_id": SHA1, "user": {"login": "markcromwell"}, "state": "APPROVED"}]
            gh.head_sha, gh.checks_by_sha[SHA2] = SHA2, [_ci_check("test", "success")]
            r_stale = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td), mirror_root=None)
            self.assertEqual((r_stale["ok"], r_stale["action"], r_stale["revision_changed"], review_calls), (False, "held", True, []))
            gh.reviews.append({"commit_id": SHA2, "user": {"login": "markcromwell"}, "state": "APPROVED"})
            r_personal = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td), mirror_root=None)
            self.assertEqual((r_personal["reason"], review_calls, gh.merge_calls), ("policy_v3_client_required", [], []))
            # Verified v3 policy gate + App check unblocks independent review and merge.
            gh.reviews.clear()
            verdict = _policy_verdict()
            app_check = _ci_check(rp.POLICY_CHECK_NAME, app_id=target.review_app_id)
            gh.checks_by_sha[SHA2].append(app_check)
            with mock.patch.object(rp, "evaluate_v3_policy_gate", return_value=verdict):
                r_ok = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td), agile=mock.Mock(), mirror_root=None)
            self.assertEqual((r_ok["ok"], r_ok["action"], r_ok["human_approved_by"], review_calls), (True, "merged", verdict["approved_by"], [16]))
            # Failure case: v3 policy revoked during review -> blocks final merge and clears approver!
            revoked = dict(verdict, ok=False, reason="revoked", approved_by="")
            gh_wd = _FakeGH(patches=gh.patches, checks_by_sha={SHA1: [_ci_check("test", "success"), app_check]})
            def _withdraw_runner(_r: str, _p: int, _f: str) -> dict[str, Any]:
                gh_wd.checks_by_sha[SHA1].append(_rev_check("success"))
                return {"returncode": 0}
            with mock.patch.object(rp, "evaluate_v3_policy_gate", side_effect=[verdict, revoked]):
                r_wd = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_wd, gh_merge=gh_wd, review_runner=_withdraw_runner, state_dir=None, agile=mock.Mock(), mirror_root=None)
            self.assertEqual((r_wd["ok"], r_wd["action"], r_wd["reason"], r_wd["merged"], r_wd.get("human_approved_by"), gh_wd.merge_calls), (False, "held", "revoked", False, "", []))

    def test_changes_requested_routes_once_and_new_revision_reevaluates_to_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success")]})
            target, routed = RoutinePRTarget(repo="sovereignworks/sov-control", pr_number=16, required_ci_checks=("test",), engineering_owner="neon"), []
            def _runner(_r: str, _p: int, _f: str) -> dict[str, Any]:
                verdict = "action_required" if gh.head_sha == SHA1 else "success"
                gh.checks_by_sha[gh.head_sha].append(_rev_check(verdict, summary="Fix crash recovery"))
                return {"returncode": 0 if verdict == "success" else 1}
            r1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, failure_router=routed.append, state_dir=Path(td), mirror_root=None)
            r2 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, failure_router=routed.append, state_dir=Path(td), mirror_root=None)
            gh.head_sha, gh.checks_by_sha[SHA2] = SHA2, [_ci_check("test", "success")]
            r3 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, failure_router=routed.append, state_dir=Path(td), mirror_root=None)
            self.assertEqual((r1["ok"], r1["action"], r1["routed"], r2["routed"], len(routed), routed[0]["engineering_owner"], r3["ok"], r3["action"], r3["revision_changed"], r3["head_sha"]), (False, "changes_requested_routed", True, False, 1, "neon", True, "merged", True, SHA2))

    def test_ci_failure_routes_to_engineer_without_running_review(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "failure")]})
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test",))
            routed, called = [], []
            res = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=lambda r, p, f: (called.append(p), {})[1], failure_router=routed.append, state_dir=Path(td), mirror_root=None)
            self.assertEqual((res["ok"], res["action"], called, len(routed)), (False, "ci_failed_routed", [], 1))

    def test_spoofed_checks_hold_labels_wrong_base_and_unenrolled_repo_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh_spoof = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success", app_id=999), _rev_check("success", app_id=888)]})
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test",))
            r_spoof = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_spoof, gh_merge=gh_spoof, dry_run=True, state_dir=Path(td), mirror_root=None)
            gh_hold = _FakeGH(labels=[{"name": "production-rollout"}], checks_by_sha={SHA1: [_ci_check("test", "success"), _rev_check("success")]})
            r_hold = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_hold, gh_merge=gh_hold, state_dir=Path(td), mirror_root=None)
            gh_base = _FakeGH(base_ref="release", checks_by_sha={SHA1: [_ci_check("test", "success"), _rev_check("success")]})
            r_base = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_base, gh_merge=gh_base, state_dir=Path(td), mirror_root=None)
            self.assertEqual((r_spoof["action"], gh_spoof.merge_calls, r_hold["ok"], r_hold["action"], "hold_label_present" in r_hold["reason"], r_base["ok"], "base_ref_mismatch" in r_base["reason"]), ("waiting", [], False, "held", True, False, True))
            with self.assertRaises(PermissionError):
                reconcile_routine_pr(RoutinePRTarget(repo="sovereignworks/unrelated-repo", pr_number=1, required_ci_checks=("test",)), enrolled=ENROLLED, gh_read=gh_base, gh_merge=gh_base, state_dir=Path(td), mirror_root=None)

    def test_merge_conflict_and_head_sha_race_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gh_dirty, routed, target = _FakeGH(mergeable=False, mergeable_state="dirty", checks_by_sha={SHA1: [_ci_check("test", "success"), _rev_check("success")]}), [], RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("test",))
            r_dirty = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_dirty, gh_merge=gh_dirty, failure_router=routed.append, state_dir=Path(td), mirror_root=None)
            gh_race = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success")]})
            r_race = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_race, gh_merge=gh_race, review_runner=lambda *_a: (setattr(gh_race, "head_sha", SHA2), {"returncode": 0})[1], state_dir=Path(td), mirror_root=None)
            self.assertEqual((r_dirty["ok"], r_dirty["action"], len(routed), gh_dirty.merge_calls, r_race["ok"], r_race["action"], r_race["reason"], gh_race.merge_calls), (False, "conflict_routed", 1, [], True, "waiting", "head_sha_changed_during_review", []))

            for late_state, want_action in (("behind", "behind_routed"), ("dirty", "conflict_routed")):
                gh_late, late_routed = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success")]}), []
                def _late_runner(_r: str, _p: int, _f: str, *, _gh: _FakeGH = gh_late, _st: str = late_state) -> dict[str, Any]:
                    _gh.mergeable_state = _st
                    _gh.checks_by_sha[SHA1].append(_rev_check("success"))
                    return {"returncode": 0}
                r_late = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_late, gh_merge=gh_late, review_runner=_late_runner, failure_router=late_routed.append, state_dir=None, mirror_root=None)
                self.assertEqual((r_late["ok"], r_late["action"], r_late["merged"], gh_late.merge_calls, len(late_routed)), (False, want_action, False, [], 1), late_state)

    def test_dry_run_no_router_dedupe_terminal_ci_and_runner_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            target = RoutinePRTarget(repo="sovereignworks/sov-agile", pr_number=24, required_ci_checks=("tests", "lint"))
            gh = _FakeGH(checks_by_sha={SHA1: [_ci_check("tests", "failure"), _ci_check("lint", "success")]})
            routed: list[dict[str, Any]] = []
            r_dry = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, failure_router=routed.append, state_dir=sd, dry_run=True, mirror_root=None)
            r_none = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, failure_router=None, state_dir=sd, mirror_root=None)
            self.assertEqual((r_dry["routed"], r_none["routed"], routed), (False, False, []))
            r_live1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, failure_router=routed.append, state_dir=sd, mirror_root=None)
            gh.checks_by_sha[SHA1] = [_ci_check("tests", "success"), _ci_check("lint", "failure")]
            r_live2 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, failure_router=routed.append, state_dir=sd, mirror_root=None)
            self.assertEqual((r_live1["routed"], r_live2["routed"], len(routed)), (True, False, 1))
            for conc in ("skipped", "neutral", "stale"):
                gh_t = _FakeGH(head_sha=SHA2, checks_by_sha={SHA2: [_ci_check("tests", conc), _ci_check("lint", "success")]})
                rt = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_t, gh_merge=gh_t, state_dir=None, mirror_root=None)
                self.assertEqual((rt["ok"], rt["action"]), (False, "ci_failed_routed"), conc)
            gh_ok = _FakeGH(head_sha=SHA2, checks_by_sha={SHA2: [_ci_check("tests", "success"), _ci_check("lint", "success")]})
            r_to = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, review_runner=lambda *_a: (_ for _ in ()).throw(TimeoutError("review_timed_out")), state_dir=None, mirror_root=None)
            self.assertEqual((r_to["ok"], r_to["action"], r_to["reason"]), (False, "held", "review_runner_error:TimeoutError"))

    def test_default_review_runner_forwards_two_round_flags_and_parses_json(self) -> None:
        payload, seen_cmd = {"ok": True, "approved": False, "reason": "round_2_needs_more_work", "stop_automatic_calls": True, "escalate_to_architect": True}, []
        with mock.patch("sov_qa.routine_pr.subprocess.run", side_effect=lambda cmd, **_kw: (seen_cmd.append(list(cmd)), subprocess.CompletedProcess(cmd, 1, stdout="diag log line\n" + json.dumps(payload), stderr=""))[1]):
            out = default_review_runner()("sovereignworks/sov-agile", 24, "google", task_key="task-routine-24", expected_head_sha=SHA1, review_profile="synthetic_prototype")
        self.assertEqual((all(t in seen_cmd[0] for t in ("--task-key", "task-routine-24", "--expected-head-sha", SHA1, "--review-profile", "synthetic_prototype")), out["result"]), (True, payload))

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
            r1 = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=routed.append, state_dir=sd, mirror_root=None)
            self.assertEqual((r1["action"], r1["routed"], len(runner_calls), runner_calls[0]["task_key"], runner_calls[0]["head"]), ("changes_requested_routed", True, 1, "task-joint-24", SHA1))

            # Round 2 on SHA2 rejects -> review_direct_pr stops + escalates to architect; dry_run/router=None must not poison routing.
            gh.head_sha = SHA2
            gh.checks_by_sha[SHA2] = [_ci_check("test", "success")]
            r2_none = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=None, state_dir=sd, mirror_root=None)
            self.assertEqual((r2_none["action"], r2_none["next_owner"], r2_none["stop_automatic_calls"], r2_none["escalate_to_architect"], r2_none["routed"], len(runner_calls)), ("architect_decision_routed", "architect", True, True, False, 2))
            # Dry-run on persisted hold does not call router or runner; live call delivers architect decision once and never re-dispatches!
            r2_dry = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=routed.append, state_dir=sd, dry_run=True, mirror_root=None)
            r2_live = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=routed.append, state_dir=sd, mirror_root=None)
            gh.head_sha = "3" * 40
            gh.checks_by_sha[gh.head_sha] = [_ci_check("test", "success")]
            r3_hold = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_joint_runner, failure_router=routed.append, state_dir=sd, mirror_root=None)
            self.assertEqual((r2_dry["routed"], r2_live["routed"], r3_hold["action"], r3_hold["routed"], len(runner_calls), len(agent.prompts), len(routed), routed[-1]["next_owner"]), (False, True, "architect_decision_routed", False, 2, 2, 2, "architect"))

    def test_routine_pr_event_trigger_assignment_replay_hold_and_architect_403_notice(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd, apath = Path(td) / "state", Path(td) / "assignments.json"
            apath.write_text(json.dumps({"assignments": [{"repo": "sovereignworks/sov-agile", "pr_number": 24, "required_ci_checks": ["test"]}, {"repo": "sovereignworks/sov-control", "pr_number": 16, "required_ci_checks": ["test"]}, {"repo": "sovereignworks/sov-qa", "pr_number": 106, "required_ci_checks": ["gate-guard", "test"]}, {"repo": "sovereignworks/sov-qa", "pr_number": 999, "required_ci_checks": ["test"], "enabled": False}]}), encoding="utf-8")
            assignments = load_routine_assignments(apath)
            gh_ok, rev_calls = _FakeGH(checks_by_sha={SHA1: [_ci_check("test", "success")]}), []
            def _rev(_r: str, _p: int, _f: str) -> dict[str, Any]:
                rev_calls.append(1)
                gh_ok.checks_by_sha[SHA1].append(_rev_check("success"))
                return {"returncode": 0}
            r_un = dispatch_routine_pr_event({"event_id": "e0", "repo": "sovereignworks/sov-qa", "pr_number": 999}, assignments=assignments, enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, review_runner=_rev, state_dir=sd, mirror_root=None)
            r_go = dispatch_routine_pr_event({"event_id": "e1", "repo": "sovereignworks/sov-agile", "pr_number": 24}, assignments=assignments, enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, review_runner=_rev, state_dir=sd, mirror_root=None)
            r_rep = dispatch_routine_pr_event({"event_id": "e1", "repo": "sovereignworks/sov-agile", "pr_number": 24}, assignments=assignments, enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, review_runner=_rev, state_dir=sd, mirror_root=None)
            self.assertEqual((r_un["reason"], r_un["reconciler_invoked"], r_go["action"], r_go["merged"], r_rep["action"], r_rep["reconciler_invoked"], len(rev_calls), len(gh_ok.merge_calls)), ("unassigned_pr", False, "merged", True, "duplicate_event_ignored", False, 1, 1))
            gh_prot = _FakeGH(patches=[{"filename": "sov_budget.toml", "patch": "@@ -1 +1 @@"}], checks_by_sha={SHA1: [_ci_check("test", "success")]})
            r_hold = dispatch_routine_pr_event({"event_id": "e2", "repo": "sovereignworks/sov-control", "pr_number": 16}, assignments=assignments, enrolled=ENROLLED, gh_read=gh_prot, gh_merge=gh_prot, state_dir=sd, mirror_root=None)
            self.assertEqual((r_hold["action"], r_hold["merged"], len(gh_prot.merge_calls)), ("held", False, 0))
            rpcs: list[dict[str, Any]] = []
            class _AgileH(JsonHandler):
                def do_POST(self) -> None:
                    rpcs.append(self.read_json())
                    self.send_json(200, {"ok": True, "result": {"id": "h-1"}})
            _, agile_url = serve_http(_AgileH, self)
            notifier = agile_architect_ci_notifier(AgileClient("tok", base_url=agile_url))
            stale_jobs = [{"name": "gate-guard", "conclusion": "failure", "completed_at": "2026-12-16T06:06:10Z", "steps": [{"name": "Trusted-baseline gate tamper & exact-head approval guard", "conclusion": "failure"}]}, {"name": "test", "conclusion": "failure", "completed_at": "2026-12-16T06:06:15Z", "steps": [{"name": "Require gate-guard pass on pull_request", "conclusion": "failure"}]}]
            from sov_qa.approval_gate import format_policy_gate_summary
            pg_chk = {**_ci_check(rp.POLICY_CHECK_NAME, app_id=SOVWORKS_REVIEWER_APP_ID), "completed_at": "2026-12-16T06:07:00Z", "output_summary": format_policy_gate_summary(policy_class="C", head_sha=SHA1, base_sha="b" * 40, digest="d" * 64, reason="verified", approved_by="sovworks_architect+hq")}
            gh_403 = _FakeGH(head_sha=SHA1, patches=[{"filename": "sov_qa/review_direct.py", "patch": "@@ -1 +1 @@"}], checks_by_sha={SHA1: [_ci_check("gate-guard", "failure"), _ci_check("test", "failure"), pg_chk]}, workflow_runs=[{"id": 701, "status": "completed", "conclusion": "failure"}], workflow_jobs=stale_jobs, rerun_error=HttpClientError(403, "actions_write_required"))
            with mock.patch.object(rp, "evaluate_v3_policy_gate", return_value=_policy_verdict()):
                r_403a = dispatch_routine_pr_event({"event_id": "e3", "repo": "sovereignworks/sov-qa", "pr_number": 106}, assignments=assignments, enrolled=ENROLLED, gh_read=gh_403, gh_merge=gh_403, architect_notifier=notifier, state_dir=sd, agile=mock.Mock(), mirror_root=None)
                r_403b = dispatch_routine_pr_event({"event_id": "e4", "repo": "sovereignworks/sov-qa", "pr_number": 106}, assignments=assignments, enrolled=ENROLLED, gh_read=gh_403, gh_merge=gh_403, architect_notifier=notifier, state_dir=sd, agile=mock.Mock(), mirror_root=None)
            trig = json.loads((sd / "_trigger_state.json").read_text(encoding="utf-8"))
            self.assertEqual((r_403a["reason"], r_403a["architect_ci_notified"], r_403b["architect_ci_notified"], len(rpcs), rpcs[0]["op"], rpcs[0]["args"]["recipient"], "sender_id" in rpcs[0]["args"], trig["targets"]["sovereignworks/sov-control#16"]["action"]), ("ci_rerun_refused:403", True, False, 1, "post_handoff", "sovworks_architect", False, "held"))
            agile_architect_ci_notifier(AgileClient("tok", base_url=agile_url), sender_id="sovworks-review")({"repo": "sovereignworks/sov-qa", "pr_number": 106, "head_sha": SHA1, "run_id": 701, "reason": "ci_rerun_refused:403", "event_id": "e5"})
            self.assertEqual(rpcs[-1]["args"].get("sender_id"), "sovworks-review")
            empty_p, tick_p, tick_sd = Path(td) / "empty.json", Path(td) / "tick.json", Path(td) / "tick_state"
            empty_p.write_text(json.dumps({"assignments": []}), encoding="utf-8")
            t_empty = rp.run_assigned_routine_tick(assignments_path=empty_p, enrolled=ENROLLED, gh_read=gh_ok, gh_merge=gh_ok, state_dir=tick_sd, mirror_root=None)
            tick_p.write_text(json.dumps({"assignments": [{"repo": "sovereignworks/sov-control", "pr_number": 16, "required_ci_checks": ["test"]}]}), encoding="utf-8")
            t1, t2 = rp.run_assigned_routine_tick(assignments_path=tick_p, enrolled=ENROLLED, gh_read=gh_prot, gh_merge=gh_prot, state_dir=tick_sd, mirror_root=None), rp.run_assigned_routine_tick(assignments_path=tick_p, enrolled=ENROLLED, gh_read=gh_prot, gh_merge=gh_prot, state_dir=tick_sd, mirror_root=None)
            gh_el = _FakeGH(draft=True, base_ref="release", checks_by_sha={SHA1: [_ci_check("test", "success"), _rev_check("success")]})
            t_d1 = rp.run_assigned_routine_tick(assignments_path=tick_p, enrolled=ENROLLED, gh_read=gh_el, gh_merge=gh_el, state_dir=tick_sd, mirror_root=None)
            gh_el.draft = False
            t_d2 = rp.run_assigned_routine_tick(assignments_path=tick_p, enrolled=ENROLLED, gh_read=gh_el, gh_merge=gh_el, state_dir=tick_sd, mirror_root=None)
            gh_el.base_ref = "main"
            t_d3 = rp.run_assigned_routine_tick(assignments_path=tick_p, enrolled=ENROLLED, gh_read=gh_el, gh_merge=gh_el, state_dir=tick_sd, mirror_root=None)
            tick_p.write_text(json.dumps({"assignments": [{"repo": "sovereignworks/sov-control", "pr_number": 16, "required_ci_checks": ["test"], "enabled": False}]}), encoding="utf-8")
            t_rb = rp.run_assigned_routine_tick(assignments_path=tick_p, enrolled=ENROLLED, gh_read=gh_prot, gh_merge=gh_prot, state_dir=tick_sd, mirror_root=None)
            self.assertEqual((t_empty["action"], t_empty["processed"], t1["results"][0]["action"], t2["results"][0]["action"], t2["results"][0]["reconciler_invoked"], t_d1["results"][0]["reason"], t_d2["results"][0]["reason"], t_d3["results"][0]["action"], t_rb["action"]), ("noop", 0, "held", "duplicate_event_ignored", False, "pr_is_draft", "base_ref_mismatch:release!=main", "merged", "noop"))

    def test_merge_ready_delegation_consumer_security_and_replay_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rev_sd, mrg_sd, apath = Path(td) / "rev", Path(td) / "mrg", Path(td) / "assignments.json"
            apath.write_text(json.dumps({"assignments": [{"repo": "sovereignworks/sov-qa", "pr_number": 110, "required_ci_checks": ["test"]}]}), encoding="utf-8")
            store: dict[str, dict[str, Any]] = {}
            posted_args, replies = [], []
            class _AgileSrv(JsonHandler):
                def do_POST(self) -> None:
                    op, args = (req := self.read_json())["op"], req["args"]
                    if op == "post_handoff":
                        posted_args.append(args)
                        hid = f"h-{len(posted_args)}"
                        store[hid] = {"id": hid, "sender_id": "sovworks-review", "recipient": args["recipient"], "ref_id": args["ref_id"], "status": "open", "body": args["body"]}
                        self.send_json(200, {"ok": True, "result": store[hid]})
                    elif op == "list_handoffs":
                        self.send_json(200, {"ok": True, "result": [h for h in store.values() if h["status"] == args.get("status", "open") and h["ref_id"] == args.get("ref_id")]})
                    else:
                        replies.append(args)
                        store[args["handoff_id"]]["status"] = args["status"]
                        self.send_json(200, {"ok": True, "result": store[args["handoff_id"]]})
            _, agile_url = serve_http(_AgileSrv, self)
            agile = AgileClient("tok", base_url=agile_url)
            gh = _FakeGH(head_sha=SHA1, checks_by_sha={SHA1: [_ci_check("test", "success", cid=11), _rev_check("success", cid=22)]})
            mr_not = rp.agile_merge_ready_notifier(agile)
            t1 = rp.run_assigned_routine_tick(assignments_path=apath, enrolled=ENROLLED, gh_read=gh, gh_merge=None, merge_ready_notifier=mr_not, state_dir=rev_sd, mirror_root=None)
            t2 = rp.run_assigned_routine_tick(assignments_path=apath, enrolled=ENROLLED, gh_read=gh, gh_merge=None, merge_ready_notifier=mr_not, state_dir=rev_sd, mirror_root=None)
            t3 = dispatch_routine_pr_event({"event_id": "e-diff", "repo": "sovereignworks/sov-qa", "pr_number": 110}, assignments=load_routine_assignments(apath), enrolled=ENROLLED, gh_read=gh, gh_merge=None, merge_ready_notifier=mr_not, state_dir=rev_sd, mirror_root=None)
            self.assertEqual((t1["results"][0]["action"], t1["results"][0]["merge_ready_notified"], t2["results"][0]["action"], t3["action"], t3["merge_ready_notified"], len(posted_args), "sender_id" in posted_args[0]), ("merge_ready_delegated", True, "duplicate_event_ignored", "merge_ready_already_delegated", False, 1, False))
            h1 = dict(store["h-1"])
            r_spoof = rp.reconcile_merge_ready_handoff({**h1, "sender_id": "evil"}, assignments=load_routine_assignments(apath), enrolled=ENROLLED, gh_read=gh, gh_merge=gh, agile=agile, state_dir=mrg_sd, mirror_root=None)
            r_revoked = rp.reconcile_merge_ready_handoff({**h1, "id": "h-rev"}, assignments={}, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, agile=None, state_dir=mrg_sd, mirror_root=None)
            gh.head_sha = SHA2
            r_stale = rp.reconcile_merge_ready_handoff({**h1, "id": "h-stale"}, assignments=load_routine_assignments(apath), enrolled=ENROLLED, gh_read=gh, gh_merge=gh, agile=None, state_dir=mrg_sd, mirror_root=None)
            gh.head_sha, gh.checks_by_sha[SHA1] = SHA1, [_ci_check("test", "success")]
            r_norev = rp.reconcile_merge_ready_handoff(h1, assignments=load_routine_assignments(apath), enrolled=ENROLLED, gh_read=gh, gh_merge=gh, agile=agile, state_dir=mrg_sd, mirror_root=None)
            self.assertEqual((r_spoof["reason"], r_revoked["reason"], r_stale["reason"], r_norev["reason"], r_norev["handoff_replied"], store["h-1"]["status"], len(gh.merge_calls)), ("untrusted_handoff_sender:evil", "unassigned_or_revoked_target", "stale_head_sha", "review_check_missing_after_run", False, "open", 0))
            gh.checks_by_sha[SHA1] = [_ci_check("test", "success", cid=11), _rev_check("success", cid=22)]
            c1 = rp.consume_merge_ready_handoffs(assignments_path=apath, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, agile=agile, state_dir=mrg_sd, handoff_id="h-1", mirror_root=None)
            c2 = rp.consume_merge_ready_handoffs(assignments_path=apath, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, agile=agile, state_dir=mrg_sd, handoff_id="h-1", mirror_root=None)
            r_restart = rp.reconcile_merge_ready_handoff(h1, assignments=load_routine_assignments(apath), enrolled=ENROLLED, gh_read=gh, gh_merge=gh, agile=None, state_dir=Path(td) / "fresh_after_restart", mirror_root=None)
            self.assertEqual((c1["results"][0]["action"], c1["results"][0]["merged"], c1["results"][0]["handoff_replied"], c2["action"], r_restart["action"], len(gh.merge_calls), len(replies), store["h-1"]["status"], rp.MERGE_READY_REF_ID), ("merged", True, True, "duplicate_handoff_ignored", "already_merged", 1, 1, "replied", "qa-routine-merge-ready"))


if __name__ == "__main__":
    unittest.main()
