"""Offline tests for trusted post-R2 Architect adjudication provenance and bounded stale-head rereads."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from sov_qa.adjudication import _finding_fingerprint, adjudicate_pr_round_cap
from sov_qa.base_revalidation import SOVWORKS_REVIEWER_APP_ID
from sov_qa.policy import is_protected_path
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
    for idx, name in ((2, "r1"), (3, "r2"), (4, "r2-fixes")):
        (work / "tools" / "runner.py").write_text(f"x = {idx}\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", name)
    r1_sha = _git(work, "rev-parse", "HEAD~2")
    r2_sha = _git(work, "rev-parse", "HEAD~1")
    head_sha = _git(work, "rev-parse", "HEAD")
    tree_sha = _git(work, "rev-parse", f"{head_sha}^{{tree}}")
    _git(work, "clone", "--bare", str(work), str(mirror))
    return root, {"base_sha": base_sha, "r1_sha": r1_sha, "r2_sha": r2_sha, "head_sha": head_sha, "tree_sha": tree_sha}


class _FakeAgile:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = list(rows)
        self.last_args: dict[str, Any] = {}

    def rpc(self, op: str, **args: Any) -> Any:
        assert op == "list_handoffs"
        self.last_args = dict(args)
        rec = args.get("recipient")
        ref = args.get("ref_id")
        return [
            r for r in self.rows
            if (rec is None or r.get("recipient") == rec) and (ref is None or r.get("ref_id") == ref)
        ]


class _FakeGH:
    def __init__(
        self, shas: dict[str, str], *, files: list[str] | None = None,
        checks: list[dict[str, Any]] | None = None, reviews: list[dict[str, Any]] | None = None,
        labels: list[dict[str, str]] | None = None, state: str = "open",
    ) -> None:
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
        rec = {
            "id": cid, "name": kw["name"], "app_id": SOVWORKS_REVIEWER_APP_ID,
            "status": "completed", "conclusion": kw["conclusion"],
            "output": {"title": kw["title"], "summary": kw["summary"]},
        }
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

    def _handoff_row(
        self, *, sender: str = "sovworks_architect", recipient: str = "sovworks-review",
        ref_id: str = "adjudication:sovereignworks/sov-qa#117", verdict: str = "APPROVE",
        pr_number: int | str = 117, head_sha: str | None = None,
        raw_body: str | None = None, no_new_findings: bool = True,
    ) -> dict[str, Any]:
        payload = {
            "schema": "sov-qa.adjudication/1",
            "verdict": verdict,
            "repo": "sovereignworks/sov-qa",
            "pr_number": pr_number,
            "task_key": self.task_key,
            "head_sha": head_sha or self.shas["head_sha"],
            "tree_sha": self.shas["tree_sha"],
            "base_sha": self.shas["base_sha"],
            "parent_sha": self.shas["r2_sha"],
            "expected_prior_round_sha": self.shas["r2_sha"],
            "no_new_findings": no_new_findings,
        }
        return {
            "id": "154d182702ed4418843c588a7b5f33cd",
            "sender_id": sender,
            "recipient": recipient,
            "ref_id": ref_id,
            "body": raw_body if raw_body is not None else json.dumps(payload, separators=(",", ":")),
        }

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

    def test_pr117_style_adjudication_appends_history_and_is_protected(self) -> None:
        self.assertTrue(is_protected_path("sov_qa/adjudication.py"))
        self.assertTrue(is_protected_path("sov_qa/review_direct.py"))
        gh = _FakeGH(self.shas)
        agile = _FakeAgile([self._handoff_row()])
        enrolled = {"sovereignworks/sov-qa": {}}
        res1 = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=enrolled, gh=gh, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertTrue(res1["ok"] and res1["approved"] and res1["model_calls"] == 0)
        self.assertFalse(res1["idempotent_retry"])
        self.assertEqual(len(gh.posted_checks), 1)
        self.assertEqual(gh.posted_checks[0]["name"], REVIEW_CHECK_NAME)

        saved = json.loads(self.ledger.read_text(encoding="utf-8"))[self.task_key]
        self.assertEqual((saved["status"], saved["rounds_completed"], saved["attempts"]), ("approved", 2, 2))
        self.assertEqual(len(saved["dissent_history"]), 2)
        self.assertEqual(len(saved["archived_architect_decisions"]), 1)
        self.assertEqual(len(saved["adjudication_history"]), 1)

        # Replay posts zero duplicate checks.
        res2 = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=enrolled, gh=gh, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertTrue(res2["ok"] and res2["approved"] and res2["idempotent_retry"])
        self.assertEqual((res2["check_run_id"], len(gh.posted_checks)), (res1["check_run_id"], 1))

    def test_restart_between_check_publish_and_ledger_save_is_idempotent(self) -> None:
        gh = _FakeGH(self.shas)
        agile = _FakeAgile([self._handoff_row()])
        enrolled = {"sovereignworks/sov-qa": {}}
        with (
            patch("sov_qa.adjudication._persist_adjudication", side_effect=RuntimeError("crash_before_ledger_save")),
            self.assertRaisesRegex(RuntimeError, "crash_before_ledger_save"),
        ):
            adjudicate_pr_round_cap(
                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
                enrolled=enrolled, gh=gh, agile=agile, ledger_path=self.ledger,
                mirror_root=self.mirror_root, task_key=self.task_key,
            )
        self.assertEqual(len(gh.posted_checks), 1)
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=enrolled, gh=gh, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertTrue(res["ok"] and res["approved"] and res["idempotent_retry"])
        self.assertEqual((res["check_run_id"], len(gh.posted_checks)), (gh.posted_checks[0]["id"], 1))

    def test_provenance_and_fail_closed_cases(self) -> None:
        enrolled = {"sovereignworks/sov-qa": {}}
        good_agile = _FakeAgile([self._handoff_row()])
        cases = (
            ("no_agile_client", self._disp(), _FakeGH(self.shas), None, "disposition_provenance_unverified"),
            ("invented_receipt", self._disp(), _FakeGH(self.shas), _FakeAgile([]), "disposition_handoff_not_found"),
            ("spoofed_sender", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(sender="neon")]), "untrusted_handoff_sender"),
            ("swapped_target", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(pr_number=999)]), "handoff_body_target_mismatch"),
            ("do_not_approve_prose", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(raw_body=f"DO NOT APPROVE sovereignworks/sov-qa #117 {self.shas['head_sha']}")]), "handoff_body_not_strict_json"),
            ("prose_wrapped_json", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(raw_body="DO NOT " + self._handoff_row()["body"])]), "handoff_body_not_strict_json"),
            ("string_pr_number", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(pr_number="117")]), "handoff_body_target_mismatch"),
            ("duplicate_json_key", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(raw_body='{"verdict":"REJECT","verdict":"APPROVE"}')]), "duplicate_json_key"),
            ("swapped_head_in_handoff", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(head_sha="f" * 40)]), "handoff_body_ref_mismatch:head_sha"),
            ("missing_approve_word", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(verdict="HOLD")]), "handoff_receipt_verdict_invalid"),
            ("caller_omits_required_test", self._disp(ci_required_checks=[{"name": "gate-guard", "id": 101}]), _FakeGH(self.shas, checks=[{"id": 101, "name": "gate-guard", "status": "completed", "conclusion": "success"}]), good_agile, "required_ci_check_not_green:test"),
            ("untrusted_adjudicator", self._disp(adjudicator="neon"), _FakeGH(self.shas), good_agile, "untrusted_adjudicator"),
            ("tree_mismatch", self._disp(tree_sha="a" * 40), _FakeGH(self.shas), _FakeAgile([self._handoff_row()]), "handoff_body_ref_mismatch:tree_sha"),
            ("missing_finding", self._disp(resolved_findings=[{"finding": self.findings[0], "status": "resolved"}]), _FakeGH(self.shas), good_agile, "unresolved_findings"),
            ("new_findings_open", self._disp(no_new_findings=False), _FakeGH(self.shas), good_agile, "new_findings_not_cleared"),
            ("hold_label", self._disp(), _FakeGH(self.shas, labels=[{"name": "hold"}]), good_agile, "hold_label_present"),
            ("protected_unapproved", self._disp(), _FakeGH(self.shas, files=["sov_qa/adjudication.py"]), good_agile, "protected_approval_required"),
        )
        for name, disp, gh, agile, needle in cases:
            with self.subTest(case=name):
                res = adjudicate_pr_round_cap(
                    repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=disp,
                    enrolled=enrolled, gh=gh, agile=agile, ledger_path=self.ledger,
                    mirror_root=self.mirror_root, task_key=self.task_key,
                )
                self.assertFalse(res["ok"] or res["approved"])
                self.assertIn(needle, res["reason"])
                self.assertEqual(gh.posted_checks, [])

        # Protected file with exact-head @markcromwell approval passes.
        gh_ok = _FakeGH(self.shas, files=["sov_qa/adjudication.py"], reviews=[{"state": "APPROVED", "commit_id": self.shas["head_sha"], "user": {"login": "markcromwell"}}])
        res_ok = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117,
            disposition=self._disp(resolved_findings=[_finding_fingerprint(f) for f in self.findings]),
            enrolled=enrolled, gh=gh_ok, agile=good_agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertTrue(res_ok["ok"] and res_ok["approved"])

    def test_real_enrolled_repos_schema_and_unrelated_repair_path_rejected(self) -> None:
        real_enrolled = {
            "owner": "sovereignworks",
            "external_product_repos": ["sov-workflow"],
            "council_readonly_repos": ["sov-qa"],
        }
        gh = _FakeGH(self.shas)
        agile = _FakeAgile([self._handoff_row()])
        # Real enrolled-repos.json format is recognized (no repo_not_enrolled false rejection).
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=real_enrolled, gh=gh, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertTrue(res["ok"] and res["approved"], res)

        # Unrelated repair file outside ledger policy_paths is rejected fail-closed (fresh ledger/no replay).
        bad_ledger = self.td / "ledger_bad.json"
        entry = json.loads(self.ledger.read_text(encoding="utf-8"))[self.task_key]
        entry["status"] = "awaiting_architect_decision"
        entry["adjudication_history"] = []
        entry["architect_decision"] = {"reason": "round_2_needs_more_work", "prior_sha": self.shas["r2_sha"], "stop_automatic_calls": True}
        entry["policy_paths"] = ["tools/other.py"]
        bad_ledger.write_text(json.dumps({self.task_key: entry, self.pr_key: entry}), encoding="utf-8")
        gh2 = _FakeGH(self.shas)
        res_bad = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=real_enrolled, gh=gh2, agile=agile, ledger_path=bad_ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertFalse(res_bad["ok"] or res_bad["approved"])
        self.assertIn("unrelated_repair_path:tools/runner.py", res_bad["reason"])
        self.assertEqual(gh2.posted_checks, [])

    def test_bounded_stale_head_reread_resolves_or_stops_cleanly(self) -> None:
        sleeps: list[float] = []
        gh_lag = _StaleThenFreshGH([self.shas["r2_sha"], self.shas["r2_sha"], self.shas["head_sha"]])
        _, got = _fetch_pr_with_head_reread(gh_lag, "sovereignworks", "sov-qa", 117, expected_head_sha=self.shas["head_sha"], retry_backoff_s=0.1, sleep_fn=sleeps.append)
        self.assertEqual((got, gh_lag.calls, len(sleeps)), (self.shas["head_sha"], 3, 2))

        sleeps2: list[float] = []
        gh_stuck = _StaleThenFreshGH([self.shas["r2_sha"]])
        _, stuck = _fetch_pr_with_head_reread(gh_stuck, "sovereignworks", "sov-qa", 117, expected_head_sha=self.shas["head_sha"], retry_backoff_s=0.1, sleep_fn=sleeps2.append)
        self.assertEqual((stuck, gh_stuck.calls, len(sleeps2)), (self.shas["r2_sha"], 1 + MAX_STALE_HEAD_REREADS, MAX_STALE_HEAD_REREADS))


if __name__ == "__main__":
    unittest.main()
