"""Unit & integration tests for scoped routine PR review & merge reconciliation (no auto-deploy)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.http_util import HttpClientError
from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.routine_pr import (
    SOVWORKS_REVIEWER_APP_ID,
    RoutinePRTarget,
    reconcile_routine_pr,
)
from sov_qa.ship import GITHUB_ACTIONS_APP_ID

SHA1 = "1" * 40
SHA2 = "2" * 40
MERGE_SHA = "a" * 40
ENROLLED = {"owner": "sovereignworks", "direct_review_repos": ("sov-agile", "sov-control", "sov-qa")}


class _FakeGH:
    def __init__(
        self,
        *,
        head_sha: str = SHA1,
        base_ref: str = "main",
        state: str = "open",
        draft: bool = False,
        merged: bool = False,
        merge_commit_sha: str = "",
        mergeable: bool | None = True,
        mergeable_state: str = "clean",
        labels: list[dict[str, str]] | None = None,
        patches: list[dict[str, Any]] | None = None,
        reviews: list[dict[str, Any]] | None = None,
        checks_by_sha: dict[str, list[dict[str, Any]]] | None = None,
        merge_error: HttpClientError | None = None,
    ) -> None:
        self.head_sha = head_sha
        self.base_ref = base_ref
        self.state = state
        self.draft = draft
        self.merged = merged
        self.merge_commit_sha = merge_commit_sha
        self.mergeable = mergeable
        self.mergeable_state = mergeable_state
        self.labels = labels or []
        self.patches = patches if patches is not None else [{"filename": "src/app.py", "patch": "@@ -1 +1 @@"}]
        self.reviews = reviews or []
        self.checks_by_sha = checks_by_sha or {}
        self.merge_error = merge_error
        self.merge_calls: list[tuple[str, str, int, str, str]] = []

    def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        del owner, repo
        return {
            "number": number,
            "state": self.state,
            "draft": self.draft,
            "merged": self.merged,
            "merge_commit_sha": self.merge_commit_sha,
            "mergeable": self.mergeable,
            "mergeable_state": self.mergeable_state,
            "labels": self.labels,
            "head": {"sha": self.head_sha},
            "base": {"ref": self.base_ref, "sha": "b" * 40},
        }

    def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        del owner, repo, number
        return list(self.patches)

    def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        del owner, repo, number
        return list(self.reviews)

    def list_check_runs(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        del owner, repo
        return list(self.checks_by_sha.get(sha, []))

    def merge_pr(self, owner: str, repo: str, number: int, *, sha: str, method: str = "squash") -> dict[str, Any]:
        self.merge_calls.append((owner, repo, number, sha, method))
        if self.merge_error is not None:
            raise self.merge_error
        if sha != self.head_sha:
            raise HttpClientError(409, "Head branch was modified")
        self.merged = True
        self.state = "closed"
        self.merge_commit_sha = MERGE_SHA
        return {"merged": True, "sha": MERGE_SHA}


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

            # Exact-head approval on SHA2 unblocks independent review and merge
            gh.reviews.append({"commit_id": SHA2, "user": {"login": "markcromwell"}, "state": "APPROVED"})
            r_ok = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh, gh_merge=gh, review_runner=_runner, state_dir=Path(td))
            self.assertTrue(r_ok["ok"])
            self.assertEqual(r_ok["action"], "merged")
            self.assertEqual(r_ok["human_approved_by"], "markcromwell")
            self.assertEqual(review_calls, [16])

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


if __name__ == "__main__":
    unittest.main()
