"""Unit tests for Architect adjudication of approved_head_not_ancestor_of_new_head holds."""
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


class AncestryHoldAdjudicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        work = self.root / "work"
        mirror = self.root / "sov-agent.git"
        work.mkdir()
        _git(work, "init", "-b", "main")
        (work / "a.py").write_text("a = 1\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "base0")

        _git(work, "checkout", "-b", "feat/pr109")
        (work / "a.py").write_text("a = 2\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "approved-r2")
        approved_sha = _git(work, "rev-parse", "HEAD")

        _git(work, "checkout", "main")
        (work / "b.py").write_text("b = 1\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "main-110")
        base_sha = _git(work, "rev-parse", "HEAD")

        # Simulated failed rebase (does NOT have approved_sha as ancestor)
        _git(work, "checkout", "-b", "feat/rebase")
        (work / "a.py").write_text("a = 2\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "rebased")
        rebase_sha = _git(work, "rev-parse", "HEAD")

        # Clean merge preserving approved_sha and base_sha + small cleanup
        _git(work, "checkout", "feat/pr109")
        _git(work, "merge", "--no-edit", "main")
        merge_sha = _git(work, "rev-parse", "HEAD")
        (work / "b.py").write_text("b = 2\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "cleanup")
        head_sha = _git(work, "rev-parse", "HEAD")
        tree_sha = _git(work, "rev-parse", "HEAD^{tree}")

        subprocess.run(["git", "clone", "--bare", str(work), str(mirror)], check=True, capture_output=True)
        self.shas = {
            "base_sha": base_sha, "expected_prior_round_sha": approved_sha,
            "failed_rebase_head_sha": rebase_sha, "parent_sha": merge_sha,
            "head_sha": head_sha, "tree_sha": tree_sha,
        }
        self.nit = "Low nit on approved head."
        self.fp = _finding_fingerprint(self.nit)
        self.enrolled = {"repos": ["sovereignworks/sov-agent"]}
        self.green_ci = [{"id": 101, "name": "test-pg17", "app_id": 15368, "status": "completed", "conclusion": "success"}]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _ledger(self, name: str, **overrides: Any) -> Path:
        entry: dict[str, Any] = {
            "task_key": "sovereignworks/sov-agent#109",
            "pr_key": "sovereignworks/sov-agent#109",
            "status": "awaiting_architect_decision",
            "author_login": "neon",
            "approved_sha": self.shas["expected_prior_round_sha"],
            "last_reviewed_sha": self.shas["expected_prior_round_sha"],
            "dissent_history": [{"head_sha": self.shas["expected_prior_round_sha"], "findings": [self.nit]}],
            "architect_decision": {
                "next_owner": "architect",
                "reason": "approved_head_not_ancestor_of_new_head",
                "head_sha": self.shas["failed_rebase_head_sha"],
                "prior_sha": self.shas["expected_prior_round_sha"],
                "findings": [],
                "stop_automatic_calls": True,
            },
        }
        entry.update(overrides)
        lp = self.root / name
        lp.write_text(json.dumps({"sovereignworks/sov-agent#109": entry}), encoding="utf-8")
        return lp

    def _disp_agile(self, **overrides: Any) -> tuple[dict[str, Any], _FakeAgile]:
        base: dict[str, Any] = {
            "head_sha": self.shas["head_sha"], "tree_sha": self.shas["tree_sha"],
            "base_sha": self.shas["base_sha"], "parent_sha": self.shas["parent_sha"],
            "expected_prior_round_sha": self.shas["expected_prior_round_sha"],
            "failed_rebase_head_sha": self.shas["failed_rebase_head_sha"],
            "allowed_repair_paths": ["a.py", "b.py"],
        }
        base.update(overrides)
        disp = {
            "schema_version": 1, "verdict": "APPROVE", "adjudicator": "sovworks_architect",
            "handoff_id": "handoff-anc-1", "no_new_findings": True,
            "repo": "sovereignworks/sov-agent", "pr_number": 109, "task_key": "sovereignworks/sov-agent#109",
            "resolved_findings": [{"fingerprint": self.fp, "status": "resolved"}],
            "test_evidence": {"passed": 16, "failed": 0, "command": "unittest", "head_sha": base["head_sha"]},
            **base,
        }
        receipt = {
            "schema": "sov-qa.adjudication/1", "verdict": "APPROVE",
            "repo": "sovereignworks/sov-agent", "pr_number": 109, "task_key": "sovereignworks/sov-agent#109",
            "no_new_findings": True, "resolved_fingerprints": [self.fp],
            **base,
        }
        agile = _FakeAgile([{
            "id": "handoff-anc-1", "sender_id": "sovworks_architect", "recipient": "sovworks-review",
            "ref_id": _adjudication_ref_id("sovereignworks/sov-agent", 109), "body": json.dumps(receipt),
        }])
        return disp, agile

    def test_accepts_restored_ancestry_with_explicit_delta(self) -> None:
        lp = self._ledger("ok.json")
        disp, agile = self._disp_agile()
        gh = _FakeGH(self.shas, checks=self.green_ci)
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp,
            enrolled=self.enrolled, gh=gh, agile=agile, ledger_path=lp, mirror_root=self.root,
        )
        self.assertTrue(res["ok"] and res["approved"], res)
        stored = json.loads(lp.read_text(encoding="utf-8"))["sovereignworks/sov-agent#109"]
        self.assertEqual(stored["status"], "approved")
        self.assertEqual(stored["adjudication_history"][0]["failed_rebase_head_sha"], self.shas["failed_rebase_head_sha"])

    def test_refuses_missing_rebase_sha_unrestored_ancestry_and_extra_paths(self) -> None:
        # Wrong failed_rebase_head_sha
        disp, agile = self._disp_agile(failed_rebase_head_sha="0" * 40)
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self.shas, checks=self.green_ci), agile=agile, ledger_path=self._ledger("bad_reb.json"), mirror_root=self.root,
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "failed_rebase_head_mismatch"))

        # Unrelated allowed_repair_paths
        disp, agile = self._disp_agile(allowed_repair_paths=["a.py"])
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self.shas, checks=self.green_ci), agile=agile, ledger_path=self._ledger("bad_path.json"), mirror_root=self.root,
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "unrelated_repair_path:b.py"))

        # Failed rebase head itself (approved_sha is NOT an ancestor!)
        reb_tree = _git(self.root / "sov-agent.git", "rev-parse", f"{self.shas['failed_rebase_head_sha']}^{{tree}}")
        disp, agile = self._disp_agile(
            head_sha=self.shas["failed_rebase_head_sha"], tree_sha=reb_tree, parent_sha=self.shas["base_sha"],
        )
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH({**self.shas, "head_sha": self.shas["failed_rebase_head_sha"]}, checks=self.green_ci),
            agile=agile, ledger_path=self._ledger("bad_anc.json"), mirror_root=self.root,
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "prior_round_not_ancestor"))

        # Wrong approved_sha in ledger
        disp, agile = self._disp_agile()
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self.shas, checks=self.green_ci), agile=agile,
            ledger_path=self._ledger("bad_app.json", approved_sha="1" * 40), mirror_root=self.root,
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "prior_round_sha_mismatch"))
