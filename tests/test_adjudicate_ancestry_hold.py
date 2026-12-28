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

    def _make_clean_pair(self, fps: list[str], resolved: list[dict[str, str]]) -> tuple[dict[str, Any], _FakeAgile]:
        disp, _ = self._disp_agile()
        disp["resolved_findings"] = resolved
        receipt = {
            "schema": "sov-qa.adjudication/1", "verdict": "APPROVE",
            "repo": "sovereignworks/sov-agent", "pr_number": 109, "task_key": "sovereignworks/sov-agent#109",
            "no_new_findings": True, "resolved_fingerprints": fps,
            "head_sha": self.shas["head_sha"], "tree_sha": self.shas["tree_sha"],
            "base_sha": self.shas["base_sha"], "parent_sha": self.shas["parent_sha"],
            "expected_prior_round_sha": self.shas["expected_prior_round_sha"],
            "failed_rebase_head_sha": self.shas["failed_rebase_head_sha"],
            "allowed_repair_paths": ["a.py", "b.py"],
        }
        agile = _FakeAgile([{
            "id": "handoff-anc-1", "sender_id": "sovworks_architect", "recipient": "sovworks-review",
            "ref_id": _adjudication_ref_id("sovereignworks/sov-agent", 109), "body": json.dumps(receipt),
        }])
        return disp, agile

    def test_clean_ancestry_hold_accepts_empty_and_rejects_invented(self) -> None:
        clean_lp = self._ledger(
            "clean.json",
            dissent_history=[{"head_sha": self.shas["expected_prior_round_sha"], "findings": []}],
            findings=[],
        )
        disp, agile = self._make_clean_pair([], [])
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self.shas, checks=self.green_ci), agile=agile, ledger_path=clean_lp, mirror_root=self.root,
        )
        self.assertTrue(res["ok"] and res["approved"], res)
        self.assertEqual(res["resolved_findings_count"], 0)

        # Invented finding on genuinely clean hold MUST be refused.
        disp_inv, agile_inv = self._make_clean_pair([self.fp], [{"fingerprint": self.fp, "status": "resolved"}])
        res_inv = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp_inv,
            enrolled=self.enrolled, gh=_FakeGH(self.shas, checks=self.green_ci), agile=agile_inv,
            ledger_path=self._ledger("clean_inv.json", dissent_history=[{"head_sha": self.shas["expected_prior_round_sha"], "findings": []}], findings=[]),
            mirror_root=self.root,
        )
        self.assertEqual((res_inv["ok"], res_inv["reason"]), (False, "handoff_receipt_findings_mismatch"))

    def test_ancestry_hold_unions_all_finding_sources(self) -> None:
        f_cur = "Current entry finding."
        f_dec = "Decision entry finding."
        lp = self._ledger(
            "union.json",
            findings=[f_cur],
            dissent_history=[{"head_sha": self.shas["expected_prior_round_sha"], "findings": [self.nit]}],
            architect_decision={
                "next_owner": "architect", "reason": "approved_head_not_ancestor_of_new_head",
                "head_sha": self.shas["failed_rebase_head_sha"], "prior_sha": self.shas["expected_prior_round_sha"],
                "findings": [f_dec], "stop_automatic_calls": True,
            },
        )
        # Omitting f_cur and f_dec MUST be refused.
        disp_miss, agile_miss = self._make_clean_pair([self.fp], [{"fingerprint": self.fp, "status": "resolved"}])
        res_miss = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp_miss,
            enrolled=self.enrolled, gh=_FakeGH(self.shas, checks=self.green_ci), agile=agile_miss, ledger_path=lp, mirror_root=self.root,
        )
        self.assertEqual((res_miss["ok"], res_miss["reason"]), (False, "handoff_receipt_findings_mismatch"))

        # Covering all three distinct findings passes.
        all_fps = [self.fp, _finding_fingerprint(f_cur), _finding_fingerprint(f_dec)]
        disp_ok, agile_ok = self._make_clean_pair(all_fps, [{"fingerprint": x, "status": "resolved"} for x in all_fps])
        res_ok = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp_ok,
            enrolled=self.enrolled, gh=_FakeGH(self.shas, checks=self.green_ci), agile=agile_ok, ledger_path=lp, mirror_root=self.root,
        )
        self.assertTrue(res_ok["ok"] and res_ok["approved"], res_ok)
        self.assertEqual(res_ok["resolved_findings_count"], 3)

    def test_ancestry_hold_includes_earlier_dissent_round_and_rejects_outside_rename(self) -> None:
        r1_f = "Round 1 earlier finding."
        lp = self._ledger(
            "earlier_r1.json",
            findings=[],
            dissent_history=[
                {"head_sha": self.shas["expected_prior_round_sha"], "findings": [r1_f]},
                {"head_sha": self.shas["expected_prior_round_sha"], "findings": []},
            ],
        )
        disp, agile = self._make_clean_pair([], [])
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self.shas, checks=self.green_ci), agile=agile, ledger_path=lp, mirror_root=self.root,
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "handoff_receipt_resolved_fingerprints_invalid"))

        # Rename b.py -> c.py while allowing only a.py and c.py MUST be refused.
        w = self.root / "work_ren"
        m = self.root / "ren_mirror" / "sov-agent.git"
        w.mkdir()
        m.parent.mkdir()
        _git(w, "init", "-b", "main")
        (w / "a.py").write_text("a = 1\n", encoding="utf-8")
        (w / "b.py").write_text("b = 1\n", encoding="utf-8")
        _git(w, "add", "-A")
        _git(w, "commit", "-m", "base0")
        _git(w, "checkout", "-b", "feat/r")
        (w / "a.py").write_text("a = 2\n", encoding="utf-8")
        _git(w, "add", "-A")
        _git(w, "commit", "-m", "approved")
        app_sha = _git(w, "rev-parse", "HEAD")
        _git(w, "checkout", "main")
        (w / "b.py").write_text("b = 2\n", encoding="utf-8")
        _git(w, "add", "-A")
        _git(w, "commit", "-m", "main1")
        base_sha = _git(w, "rev-parse", "HEAD")
        _git(w, "checkout", "feat/r")
        _git(w, "merge", "--no-edit", "main")
        par_sha = _git(w, "rev-parse", "HEAD")
        _git(w, "mv", "b.py", "c.py")
        _git(w, "commit", "-m", "rename-outside")
        head_sha = _git(w, "rev-parse", "HEAD")
        tree_sha = _git(w, "rev-parse", "HEAD^{tree}")
        subprocess.run(["git", "clone", "--bare", str(w), str(m)], check=True, capture_output=True)
        shas = {"base_sha": base_sha, "expected_prior_round_sha": app_sha, "parent_sha": par_sha, "head_sha": head_sha, "tree_sha": tree_sha}
        lp_ren = self._ledger(
            "ren.json", approved_sha=app_sha, last_reviewed_sha=app_sha,
            dissent_history=[{"head_sha": app_sha, "findings": []}], findings=[],
            architect_decision={"next_owner": "architect", "reason": "approved_head_not_ancestor_of_new_head", "head_sha": self.shas["failed_rebase_head_sha"], "prior_sha": app_sha, "findings": [], "stop_automatic_calls": True},
        )
        disp_ren = {
            "schema_version": 1, "verdict": "APPROVE", "adjudicator": "sovworks_architect",
            "handoff_id": "handoff-ren-1", "no_new_findings": True,
            "repo": "sovereignworks/sov-agent", "pr_number": 109, "task_key": "sovereignworks/sov-agent#109",
            "head_sha": head_sha, "tree_sha": tree_sha, "base_sha": base_sha, "parent_sha": par_sha,
            "expected_prior_round_sha": app_sha, "failed_rebase_head_sha": self.shas["failed_rebase_head_sha"],
            "allowed_repair_paths": ["a.py", "c.py"], "resolved_findings": [],
            "test_evidence": {"passed": 1, "failed": 0, "command": "unittest", "head_sha": head_sha},
        }
        rec_ren = {k: disp_ren[k] for k in ("repo", "pr_number", "task_key", "head_sha", "tree_sha", "base_sha", "parent_sha", "expected_prior_round_sha", "failed_rebase_head_sha", "allowed_repair_paths", "no_new_findings", "verdict")}
        rec_ren.update({"schema": "sov-qa.adjudication/1", "resolved_fingerprints": []})
        agile_ren = _FakeAgile([{"id": "handoff-ren-1", "sender_id": "sovworks_architect", "recipient": "sovworks-review", "ref_id": _adjudication_ref_id("sovereignworks/sov-agent", 109), "body": json.dumps(rec_ren)}])
        res_ren = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-agent", pr_number=109, disposition=disp_ren,
            enrolled=self.enrolled, gh=_FakeGH(shas, checks=self.green_ci), agile=agile_ren, ledger_path=lp_ren, mirror_root=m.parent,
        )
        self.assertEqual((res_ren["ok"], res_ren["reason"]), (False, "unrelated_repair_path:b.py"))
