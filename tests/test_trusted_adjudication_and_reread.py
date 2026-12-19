"""Offline tests for trusted post-R2 Architect adjudication and bounded stale-head rereads."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.adjudication import _finding_fingerprint, adjudicate_pr_round_cap
from sov_qa.base_revalidation import SOVWORKS_REVIEWER_APP_ID
from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.review_direct import MAX_STALE_HEAD_REREADS, _fetch_pr_with_head_reread


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


def _make_pr_mirror(root: Path) -> tuple[Path, dict[str, str]]:
    work = root / "work"
    mirror = root / "sov-qa.git"
    work.mkdir(parents=True)
    _git(work, "init", "-b", "main")
    (work / "tools").mkdir()
    (work / "tools" / "runner.py").write_text("x = 1\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "base")
    base_sha = _git(work, "rev-parse", "HEAD")

    _git(work, "checkout", "-b", "feat/fix")
    (work / "tools" / "runner.py").write_text("x = 2\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "r1")
    r1_sha = _git(work, "rev-parse", "HEAD")

    (work / "tools" / "runner.py").write_text("x = 3\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "r2")
    r2_sha = _git(work, "rev-parse", "HEAD")

    (work / "tools" / "runner.py").write_text("x = 4\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "r2-fixes")
    head_sha = _git(work, "rev-parse", "HEAD")
    tree_sha = _git(work, "rev-parse", f"{head_sha}^{{tree}}")
    _git(work, "clone", "--bare", str(work), str(mirror))
    return root, {
        "base_sha": base_sha, "r1_sha": r1_sha, "r2_sha": r2_sha, "head_sha": head_sha, "tree_sha": tree_sha,
    }


class _FakeGH:
    def __init__(self, shas: dict[str, str], *, files: list[str] | None = None, checks: list[dict[str, Any]] | None = None, reviews: list[dict[str, Any]] | None = None, labels: list[dict[str, str]] | None = None, state: str = "open") -> None:
        self.shas = shas
        self.files = files or ["tools/runner.py"]
        self.checks = list(checks) if checks is not None else [
            {"id": 101, "name": "gate-guard", "status": "completed", "conclusion": "success"},
            {"id": 102, "name": "test", "status": "completed", "conclusion": "success"},
        ]
        self.reviews = list(reviews or [])
        self.labels = list(labels or [])
        self.state = state
        self.posted_checks: list[dict[str, Any]] = []
        self.next_check_id = 900

    def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        return {
            "state": self.state, "merged": False, "labels": self.labels,
            "head": {"sha": self.shas["head_sha"]}, "base": {"sha": self.shas["base_sha"], "ref": "main"},
        }

    def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return [{"filename": f} for f in self.files]

    def list_check_runs(self, owner: str, repo: str, sha: str) -> list[dict[str, Any]]:
        return list(self.checks)

    def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return list(self.reviews)

    def create_check_run(self, owner: str, repo: str, **kw: Any) -> dict[str, Any]:
        cid = self.next_check_id
        self.next_check_id += 1
        rec = {"id": cid, "name": kw["name"], "app_id": SOVWORKS_REVIEWER_APP_ID, "status": "completed", "conclusion": kw["conclusion"], "output": {"title": kw["title"], "summary": kw["summary"]}}
        self.posted_checks.append(rec)
        self.checks.append(rec)
        return rec


class _StaleThenFreshGH:
    def __init__(self, seq: list[str]) -> None:
        self.seq = list(seq)
        self.calls = 0

    def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        sha = self.seq[min(self.calls, len(self.seq) - 1)]
        self.calls += 1
        return {"head": {"sha": sha}, "base": {"sha": "0" * 40, "ref": "main"}, "state": "open"}


class TestTrustedAdjudicationAndReread(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.mirror_root, self.shas = _make_pr_mirror(self.td / "mirrors")
        self.ledger = self.td / "ledger.json"
        self.findings = [
            "Cached resume ignores configured marker_expires_at.",
            "Same-repo fallback fails without explicit trust.",
            "Malformed approved record missing version passes preflight.",
        ]
        self.task_key = "sov-qa:pr117:runner-memory-source-and-resume-init"
        self.pr_key = "sovereignworks/sov-qa#117"
        entry = {
            "task_key": self.task_key, "pr_key": self.pr_key, "status": "awaiting_architect_decision",
            "author_family": "google", "attempts": 2, "rounds_completed": 2, "max_rounds": 2,
            "base_sha": self.shas["base_sha"], "last_reviewed_sha": self.shas["r2_sha"],
            "dissent_history": [
                {"round": 1, "head_sha": self.shas["r1_sha"], "approved": False, "findings": ["r1 issue"]},
                {"round": 2, "head_sha": self.shas["r2_sha"], "approved": False, "findings": self.findings},
            ],
            "architect_decision": {"reason": "round_2_needs_more_work", "prior_sha": self.shas["r2_sha"], "stop_automatic_calls": True},
            "alias_keys": [self.task_key, self.pr_key],
        }
        self.ledger.write_text(json.dumps({self.task_key: entry, self.pr_key: entry}), encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def _disp(self, **over: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "schema_version": 1, "verdict": "APPROVE", "handoff_id": "154d182702ed4418843c588a7b5f33cd",
            "adjudicator": "sovworks_architect", "repo": "sovereignworks/sov-qa", "pr_number": 117,
            "task_key": self.task_key, "head_sha": self.shas["head_sha"], "tree_sha": self.shas["tree_sha"],
            "base_sha": self.shas["base_sha"], "parent_sha": self.shas["r2_sha"],
            "expected_prior_round_sha": self.shas["r2_sha"], "no_new_findings": True,
            "resolved_findings": [{"finding": f, "status": "verified"} for f in self.findings],
            "test_evidence": {"passed": 30, "failed": 0, "command": "unittest tests/test_headless_batch_*.py", "head_sha": self.shas["head_sha"]},
            "ci_required_checks": [{"name": "gate-guard", "id": 101}, {"name": "test", "id": 102}],
        }
        base.update(over)
        return base

    def test_pr117_style_adjudication_appends_history_and_is_idempotent(self) -> None:
        gh = _FakeGH(self.shas)
        enrolled = {"sovereignworks/sov-qa": {}}
        res1 = adjudicate_pr_round_cap(repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(), enrolled=enrolled, gh=gh, ledger_path=self.ledger, mirror_root=self.mirror_root, task_key=self.task_key)
        self.assertTrue(res1["ok"] and res1["approved"] and res1["model_calls"] == 0)
        self.assertFalse(res1["idempotent_retry"])
        self.assertEqual(len(gh.posted_checks), 1)
        self.assertEqual(gh.posted_checks[0]["name"], REVIEW_CHECK_NAME)

        data = json.loads(self.ledger.read_text(encoding="utf-8"))
        saved = data[self.task_key]
        self.assertEqual((saved["status"], saved["rounds_completed"], saved["attempts"]), ("approved", 2, 2))
        self.assertEqual(len(saved["dissent_history"]), 2)
        self.assertEqual(len(saved["archived_architect_decisions"]), 1)
        self.assertEqual(len(saved["adjudication_history"]), 1)

        # Replay of exact same handoff + refs is idempotent and posts zero duplicate checks.
        res2 = adjudicate_pr_round_cap(repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(), enrolled=enrolled, gh=gh, ledger_path=self.ledger, mirror_root=self.mirror_root, task_key=self.task_key)
        self.assertTrue(res2["ok"] and res2["approved"] and res2["idempotent_retry"])
        self.assertEqual(res2["check_run_id"], res1["check_run_id"])
        self.assertEqual(len(gh.posted_checks), 1)

    def test_fail_closed_cases(self) -> None:
        enrolled = {"sovereignworks/sov-qa": {}}
        cases = (
            ("untrusted_adjudicator", self._disp(adjudicator="neon"), _FakeGH(self.shas), "untrusted_adjudicator"),
            ("tree_mismatch", self._disp(tree_sha="a" * 40), _FakeGH(self.shas), "tree_sha_mismatch"),
            ("parent_mismatch", self._disp(parent_sha=self.shas["r1_sha"]), _FakeGH(self.shas), "parent_sha_mismatch"),
            ("missing_finding", self._disp(resolved_findings=[{"finding": self.findings[0], "status": "resolved"}]), _FakeGH(self.shas), "unresolved_findings"),
            ("new_findings_open", self._disp(no_new_findings=False), _FakeGH(self.shas), "new_findings_not_cleared"),
            ("missing_test_evidence", self._disp(test_evidence={"passed": 0, "failed": 0, "command": "x", "head_sha": self.shas["head_sha"]}), _FakeGH(self.shas), "missing_or_invalid_test_evidence"),
            ("ci_not_green", self._disp(), _FakeGH(self.shas, checks=[{"id": 101, "name": "gate-guard", "status": "completed", "conclusion": "success"}]), "required_ci_check_not_green:test"),
            ("hold_label", self._disp(), _FakeGH(self.shas, labels=[{"name": "hold"}]), "hold_label_present"),
            ("protected_unapproved", self._disp(), _FakeGH(self.shas, files=["sov_qa/adjudication.py"]), "protected_approval_required"),
        )
        for name, disp, gh, needle in cases:
            with self.subTest(case=name):
                res = adjudicate_pr_round_cap(repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=disp, enrolled=enrolled, gh=gh, ledger_path=self.ledger, mirror_root=self.mirror_root, task_key=self.task_key)
                self.assertFalse(res["ok"] or res["approved"])
                self.assertIn(needle, res["reason"])
                self.assertEqual(gh.posted_checks, [])

        # Protected file with exact-head @markcromwell approval passes.
        gh_ok = _FakeGH(self.shas, files=["sov_qa/adjudication.py"], reviews=[{"state": "APPROVED", "commit_id": self.shas["head_sha"], "user": {"login": "markcromwell"}}])
        res_ok = adjudicate_pr_round_cap(repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(resolved_findings=[_finding_fingerprint(f) for f in self.findings]), enrolled=enrolled, gh=gh_ok, ledger_path=self.ledger, mirror_root=self.mirror_root, task_key=self.task_key)
        self.assertTrue(res_ok["ok"] and res_ok["approved"])

        # Reusing same handoff_id for a different head fails closed.
        res_replay = adjudicate_pr_round_cap(repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(tree_sha="b" * 40), enrolled=enrolled, gh=_FakeGH(self.shas), ledger_path=self.ledger, mirror_root=self.mirror_root, task_key=self.task_key)
        self.assertEqual(res_replay["reason"], "tree_sha_mismatch")

    def test_bounded_stale_head_reread_resolves_or_stops_cleanly(self) -> None:
        sleeps: list[float] = []
        gh_lag = _StaleThenFreshGH([self.shas["r2_sha"], self.shas["r2_sha"], self.shas["head_sha"]])
        _, got = _fetch_pr_with_head_reread(gh_lag, "sovereignworks", "sov-qa", 117, expected_head_sha=self.shas["head_sha"], retry_backoff_s=0.1, sleep_fn=sleeps.append)
        self.assertEqual(got, self.shas["head_sha"])
        self.assertEqual(gh_lag.calls, 3)
        self.assertEqual(len(sleeps), 2)

        sleeps2: list[float] = []
        gh_stuck = _StaleThenFreshGH([self.shas["r2_sha"]])
        _, stuck = _fetch_pr_with_head_reread(gh_stuck, "sovereignworks", "sov-qa", 117, expected_head_sha=self.shas["head_sha"], retry_backoff_s=0.1, sleep_fn=sleeps2.append)
        self.assertEqual(stuck, self.shas["r2_sha"])
        self.assertEqual(gh_stuck.calls, 1 + MAX_STALE_HEAD_REREADS)
        self.assertEqual(len(sleeps2), MAX_STALE_HEAD_REREADS)


if __name__ == "__main__":
    unittest.main()
