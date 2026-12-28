"""Unit tests for Architect adjudication of seat_recovery_exhausted holds."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.adjudication import (
    _adjudication_ref_id,
    _finding_fingerprint,
    adjudicate_pr_round_cap,
)
from tests._adjudication_fixtures import _FakeAgile, _FakeGH


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


class SeatRecoveryAdjudicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        work = self.root / "work"
        mirror = self.root / "sov-qa.git"
        work.mkdir()
        _git(work, "init", "-b", "main")
        (work / "tools").mkdir()
        (work / "tools" / "runner.py").write_text("x = 1\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "base")
        base_sha = _git(work, "rev-parse", "HEAD")

        _git(work, "checkout", "-b", "feat/fix")
        (work / "tools" / "runner.py").write_text("x = 2\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "interrupted-r1")
        r1_sha = _git(work, "rev-parse", "HEAD")

        (work / "tools" / "runner.py").write_text("x = 3\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "fix-1")
        fix1_sha = _git(work, "rev-parse", "HEAD")

        (work / "tools" / "runner.py").write_text("x = 4\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "fix-2")
        head_sha = _git(work, "rev-parse", "HEAD")
        tree_sha = _git(work, "rev-parse", "HEAD^{tree}")

        _git(work, "checkout", "main")
        _git(work, "checkout", "-b", "other-branch")
        (work / "tools" / "runner.py").write_text("x = 99\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "unrelated")
        unrelated_sha = _git(work, "rev-parse", "HEAD")

        subprocess.run(["git", "clone", "--bare", str(work), str(mirror)], check=True, capture_output=True)
        self.shas = {
            "base_sha": base_sha, "expected_prior_round_sha": r1_sha,
            "parent_sha": fix1_sha, "head_sha": head_sha, "tree_sha": tree_sha,
            "unrelated_sha": unrelated_sha,
        }
        self.finding = "Real FIFO deadlock reproduced on interrupted head."
        self.fp = _finding_fingerprint(self.finding)
        self.enrolled = {"repos": ["sovereignworks/sov-qa"]}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_ledger(self, name: str = "ledger.json", **overrides: Any) -> Path:
        entry: dict[str, Any] = {
            "task_key": "sovereignworks/sov-qa#141",
            "pr_key": "sovereignworks/sov-qa#141",
            "status": "awaiting_architect_decision",
            "in_progress_round": 1,
            "in_progress_head_sha": self.shas["expected_prior_round_sha"],
            "author_login": "neon",
            "seat_recovery": {"seats": {"0": {"family": "openai", "status": "completed"}, "1": {"family": "xai", "status": "exhausted"}}},
            "architect_decision": {
                "next_owner": "architect",
                "reason": "seat_recovery_exhausted",
                "head_sha": self.shas["expected_prior_round_sha"],
                "findings": [self.finding, "Seat 2 infra/routing fault: reviewer_infra_failed:http_503"],
                "stop_automatic_calls": True,
            },
        }
        entry.update(overrides)
        lp = self.root / name
        lp.write_text(json.dumps({"sovereignworks/sov-qa#141": entry}), encoding="utf-8")
        return lp

    def _disp_and_agile(self, *, fps: list[str] | None = None, prior_sha: str | None = None, head_sha: str | None = None, parent_sha: str | None = None, tree_sha: str | None = None) -> tuple[dict[str, Any], _FakeAgile]:
        use_head = head_sha or self.shas["head_sha"]
        use_parent = parent_sha or self.shas["parent_sha"]
        use_tree = tree_sha or self.shas["tree_sha"]
        use_prior = prior_sha or self.shas["expected_prior_round_sha"]
        use_fps = [self.fp] if fps is None else fps
        disp = {
            "schema_version": 1, "verdict": "APPROVE", "adjudicator": "sovworks_architect",
            "handoff_id": "handoff-seat-1", "no_new_findings": True,
            "repo": "sovereignworks/sov-qa", "pr_number": 141, "task_key": "sovereignworks/sov-qa#141",
            "head_sha": use_head, "tree_sha": use_tree, "base_sha": self.shas["base_sha"],
            "parent_sha": use_parent, "expected_prior_round_sha": use_prior,
            "resolved_findings": [{"fingerprint": fp, "status": "resolved"} for fp in use_fps],
            "test_evidence": {"passed": 64, "failed": 0, "command": "unittest", "head_sha": use_head},
        }
        receipt = {
            "schema": "sov-qa.adjudication/1", "verdict": "APPROVE",
            "repo": "sovereignworks/sov-qa", "pr_number": 141, "task_key": "sovereignworks/sov-qa#141",
            "head_sha": use_head, "tree_sha": use_tree, "base_sha": self.shas["base_sha"],
            "parent_sha": use_parent, "expected_prior_round_sha": use_prior,
            "no_new_findings": True, "resolved_fingerprints": use_fps,
        }
        agile = _FakeAgile([{
            "id": "handoff-seat-1", "sender_id": "sovworks_architect", "recipient": "sovworks-review",
            "ref_id": _adjudication_ref_id("sovereignworks/sov-qa", 141), "body": json.dumps(receipt),
        }])
        return disp, agile

    def test_accepts_seat_recovery_exhausted_and_preserves_history(self) -> None:
        lp = self._base_ledger()
        disp, agile = self._disp_and_agile()
        gh = _FakeGH(self.shas)
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
            enrolled=self.enrolled, gh=gh, agile=agile, ledger_path=lp, mirror_root=self.root,
        )
        self.assertTrue(res["ok"] and res["approved"], res)
        self.assertEqual(len(gh.posted_checks), 1)
        stored = json.loads(lp.read_text(encoding="utf-8"))["sovereignworks/sov-qa#141"]
        self.assertEqual(stored["status"], "approved")
        self.assertNotIn("in_progress_head_sha", stored)
        self.assertNotIn("architect_decision", stored)
        self.assertEqual(stored["seat_recovery"]["seats"]["1"]["status"], "exhausted")
        self.assertEqual(stored["archived_architect_decisions"][0]["reason"], "seat_recovery_exhausted")
        self.assertEqual(stored["archived_architect_decisions"][0]["interrupted_head_sha"], self.shas["expected_prior_round_sha"])

    def test_refuses_invalid_seat_recovery_states(self) -> None:
        cases = [
            ("reserved_at", self._base_ledger("l1.json", reserved_at="2026-12-28T19:00:00Z"), self._disp_and_agile(), _FakeGH(self.shas), "review_in_progress"),
            ("in_prog_mismatch", self._base_ledger("l2.json", in_progress_head_sha=self.shas["base_sha"]), self._disp_and_agile(), _FakeGH(self.shas), "review_in_progress"),
            ("prior_mismatch", self._base_ledger("l3.json"), self._disp_and_agile(prior_sha=self.shas["base_sha"]), _FakeGH(self.shas), "prior_round_sha_mismatch"),
            ("wrong_finding", self._base_ledger("l4.json"), self._disp_and_agile(fps=["0" * 16]), _FakeGH(self.shas), "handoff_receipt_findings_mismatch"),
            ("empty_findings", self._base_ledger("l5.json"), self._disp_and_agile(fps=[]), _FakeGH(self.shas), "handoff_receipt_resolved_fingerprints_invalid"),
            ("ci_not_green", self._base_ledger("l6.json"), self._disp_and_agile(), _FakeGH(self.shas, checks=[{"id": 101, "name": "gate-guard", "app_id": 15368, "status": "completed", "conclusion": "success"}, {"id": 102, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "failure"}]), "required_ci_check_not_green:test"),
            ("unknown_reason", self._base_ledger("l7.json", architect_decision={"reason": "other_hold", "head_sha": self.shas["expected_prior_round_sha"], "findings": [self.finding]}), self._disp_and_agile(), _FakeGH(self.shas), "ledger_hold_ineligible:other_hold"),
        ]
        for label, lp, (disp, agile), gh, expected in cases:
            with self.subTest(label=label):
                res = adjudicate_pr_round_cap(
                    repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
                    enrolled=self.enrolled, gh=gh, agile=agile, ledger_path=lp, mirror_root=self.root,
                )
                self.assertFalse(res["ok"], f"{label}: {res}")
                self.assertEqual(res["reason"], expected, f"{label}: {res}")

        # Non-ancestor interrupted SHA refused against real git mirror.
        lp = self._base_ledger()
        unrel = self.shas["unrelated_sha"]
        unrel_parent = _git(self.root / "sov-qa.git", "rev-parse", f"{unrel}^")
        unrel_tree = _git(self.root / "sov-qa.git", "rev-parse", f"{unrel}^{{tree}}")
        disp, agile = self._disp_and_agile(head_sha=unrel, parent_sha=unrel_parent, tree_sha=unrel_tree)
        gh = _FakeGH({**self.shas, "head_sha": unrel})
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
            enrolled=self.enrolled, gh=gh, agile=agile, ledger_path=lp, mirror_root=self.root,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "prior_round_not_ancestor")
