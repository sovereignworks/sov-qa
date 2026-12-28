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
    _make_agent_call_verifier,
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
        self.old_finding = "Old finding on interrupted round 1 head."
        self.f_openai = "Circular wait found by OpenAI on parent SHA."
        self.f_xai = "Circular wait found by xAI on parent SHA."
        self.all_fps = [
            _finding_fingerprint(self.old_finding),
            _finding_fingerprint(self.f_openai),
            _finding_fingerprint(self.f_xai),
        ]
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
            "seat_recovery": {
                "binding": {"author_family": "google"},
                "seats": {"0": {"family": "openai", "status": "completed"}, "1": {"family": "xai", "status": "exhausted"}},
            },
            "architect_decision": {
                "next_owner": "architect",
                "reason": "seat_recovery_exhausted",
                "head_sha": self.shas["expected_prior_round_sha"],
                "findings": [self.old_finding, "Seat 2 infra/routing fault: reviewer_infra_failed:http_503"],
                "stop_automatic_calls": True,
            },
        }
        entry.update(overrides)
        lp = self.root / name
        lp.write_text(json.dumps({"sovereignworks/sov-qa#141": entry}), encoding="utf-8")
        return lp

    def _paired(self, *, head_sha: str | None = None) -> list[dict[str, Any]]:
        sha = head_sha or self.shas["parent_sha"]
        return [
            {"call_id": "call-oa-1", "family": "openai", "verdict": "CHANGES_REQUESTED", "head_sha": sha, "findings": [self.f_openai]},
            {"call_id": "call-xa-2", "family": "xai", "verdict": "CHANGES_REQUESTED", "head_sha": sha, "findings": [self.f_xai]},
        ]

    def _disp_and_agile(
        self, *, fps: list[str] | None = None, prior_sha: str | None = None,
        head_sha: str | None = None, parent_sha: str | None = None, tree_sha: str | None = None,
        base_sha: str | None = None, paired: list[dict[str, Any]] | None = None,
        allowed_paths: list[str] | None = None, author_family: str = "google",
    ) -> tuple[dict[str, Any], _FakeAgile]:
        use_head = head_sha or self.shas["head_sha"]
        use_parent = parent_sha or self.shas["parent_sha"]
        use_tree = tree_sha or self.shas["tree_sha"]
        use_base = base_sha or self.shas["base_sha"]
        use_prior = prior_sha or self.shas["expected_prior_round_sha"]
        use_fps = self.all_fps if fps is None else fps
        use_paired = self._paired(head_sha=use_parent) if paired is None else paired
        use_paths = ["tools/runner.py"] if allowed_paths is None else allowed_paths
        disp: dict[str, Any] = {
            "schema_version": 1, "verdict": "APPROVE", "adjudicator": "sovworks_architect",
            "handoff_id": "handoff-seat-1", "no_new_findings": True,
            "repo": "sovereignworks/sov-qa", "pr_number": 141, "task_key": "sovereignworks/sov-qa#141",
            "head_sha": use_head, "tree_sha": use_tree, "base_sha": use_base,
            "parent_sha": use_parent, "expected_prior_round_sha": use_prior,
            "resolved_findings": [{"fingerprint": fp, "status": "resolved"} for fp in use_fps],
            "test_evidence": {"passed": 64, "failed": 0, "command": "unittest", "head_sha": use_head},
            "paired_dissents": use_paired, "allowed_repair_paths": use_paths, "author_family": author_family,
        }
        receipt = {
            "schema": "sov-qa.adjudication/1", "verdict": "APPROVE",
            "repo": "sovereignworks/sov-qa", "pr_number": 141, "task_key": "sovereignworks/sov-qa#141",
            "head_sha": use_head, "tree_sha": use_tree, "base_sha": use_base,
            "parent_sha": use_parent, "expected_prior_round_sha": use_prior,
            "no_new_findings": True, "resolved_fingerprints": use_fps,
            "paired_dissents": use_paired, "allowed_repair_paths": use_paths, "author_family": author_family,
        }
        agile = _FakeAgile([{
            "id": "handoff-seat-1", "sender_id": "sovworks_architect", "recipient": "sovworks-review",
            "ref_id": _adjudication_ref_id("sovereignworks/sov-qa", 141), "body": json.dumps(receipt),
        }])
        return disp, agile

    def test_accepts_paired_dissents_and_preserves_history(self) -> None:
        lp = self._base_ledger()
        disp, agile = self._disp_and_agile()
        gh = _FakeGH(self.shas)
        seen_calls: list[str] = []

        def verify_call(rec: dict[str, Any]) -> tuple[bool, str]:
            seen_calls.append(rec["call_id"])
            return True, ""

        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
            enrolled=self.enrolled, gh=gh, agile=agile, ledger_path=lp, mirror_root=self.root,
            verify_call_fn=verify_call,
        )
        self.assertTrue(res["ok"] and res["approved"], res)
        self.assertEqual(seen_calls, ["call-oa-1", "call-xa-2"])
        self.assertEqual(len(gh.posted_checks), 1)
        self.assertIn("NOT a reviewer approval", gh.posted_checks[0]["output_summary"])
        self.assertIn("Call records: verified by program", gh.posted_checks[0]["output_summary"])
        stored = json.loads(lp.read_text(encoding="utf-8"))["sovereignworks/sov-qa#141"]
        self.assertEqual(stored["status"], "approved")
        self.assertNotIn("in_progress_head_sha", stored)
        self.assertEqual(stored["seat_recovery"]["seats"]["1"]["status"], "exhausted")
        self.assertEqual(stored["archived_architect_decisions"][0]["interrupted_head_sha"], self.shas["expected_prior_round_sha"])
        self.assertEqual(len(stored["adjudication_history"][0]["paired_dissents"]), 2)
        self.assertEqual(stored["adjudication_history"][0]["call_verification"], "verified_by_program")

    def test_refuses_all_missing_and_invalid_conditions(self) -> None:
        unrel = self.shas["unrelated_sha"]
        unrel_parent = _git(self.root / "sov-qa.git", "rev-parse", f"{unrel}^")
        unrel_tree = _git(self.root / "sov-qa.git", "rev-parse", f"{unrel}^{{tree}}")
        one_dissent = [self._paired()[0]]
        same_family = [
            {"call_id": "call-oa-1", "family": "openai", "verdict": "CHANGES_REQUESTED", "head_sha": self.shas["parent_sha"], "findings": [self.f_openai]},
            {"call_id": "call-oa-2", "family": "openai", "verdict": "CHANGES_REQUESTED", "head_sha": self.shas["parent_sha"], "findings": [self.f_xai]},
        ]
        builder_family = [
            {"call_id": "call-g-1", "family": "google", "verdict": "CHANGES_REQUESTED", "head_sha": self.shas["parent_sha"], "findings": [self.f_openai]},
            {"call_id": "call-xa-2", "family": "xai", "verdict": "CHANGES_REQUESTED", "head_sha": self.shas["parent_sha"], "findings": [self.f_xai]},
        ]
        wrong_parent_dissent = self._paired(head_sha=self.shas["expected_prior_round_sha"])
        child_dissent = self._paired(head_sha=self.shas["head_sha"])
        missing_xai_fp = self.all_fps[:2]
        red_ci = [
            {"id": 101, "name": "gate-guard", "app_id": 15368, "status": "completed", "conclusion": "success"},
            {"id": 102, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "failure"},
        ]
        empty_dissent_findings = [
            {"call_id": "call-oa-1", "family": "openai", "verdict": "CHANGES_REQUESTED", "head_sha": self.shas["parent_sha"], "findings": []},
            {"call_id": "call-xa-2", "family": "xai", "verdict": "CHANGES_REQUESTED", "head_sha": self.shas["parent_sha"], "findings": []},
        ]
        cases = [
            ("one_dissent", self._base_ledger("l1.json"), self._disp_and_agile(paired=one_dissent), _FakeGH(self.shas), "paired_dissents_insufficient"),
            ("same_family", self._base_ledger("l2.json"), self._disp_and_agile(paired=same_family), _FakeGH(self.shas), "paired_dissents_same_family"),
            ("builder_family", self._base_ledger("l3.json"), self._disp_and_agile(paired=builder_family), _FakeGH(self.shas), "paired_dissents_builder_family"),
            ("empty_dissent_findings", self._base_ledger("l3b.json"), self._disp_and_agile(paired=empty_dissent_findings, fps=[_finding_fingerprint(self.old_finding)]), _FakeGH(self.shas), "paired_dissent_findings_required"),
            ("dissent_wrong_head", self._base_ledger("l4.json"), self._disp_and_agile(paired=wrong_parent_dissent), _FakeGH(self.shas), "paired_dissent_head_mismatch"),
            ("missing_second_fp", self._base_ledger("l5.json"), self._disp_and_agile(fps=missing_xai_fp), _FakeGH(self.shas), "handoff_receipt_findings_mismatch"),
            ("outside_allowed_path", self._base_ledger("l6.json"), self._disp_and_agile(allowed_paths=["other/file.py"]), _FakeGH(self.shas), "unrelated_repair_path:tools/runner.py"),
            ("missing_allowed_paths", self._base_ledger("l7.json"), self._disp_and_agile(allowed_paths=[]), _FakeGH(self.shas), "allowed_repair_paths_missing"),
            ("newer_dissent_child", self._base_ledger("l8.json"), self._disp_and_agile(paired=child_dissent), _FakeGH(self.shas), "newer_dissent_on_head"),
            ("wrong_git_parent", self._base_ledger("l9.json"), self._disp_and_agile(parent_sha=self.shas["expected_prior_round_sha"]), _FakeGH(self.shas), "parent_sha_mismatch"),
            ("wrong_child_tree", self._base_ledger("l10.json"), self._disp_and_agile(tree_sha="0" * 40), _FakeGH(self.shas), "tree_sha_mismatch"),
            ("red_ci", self._base_ledger("l11.json"), self._disp_and_agile(), _FakeGH(self.shas, checks=red_ci), "required_ci_check_not_green:test"),
            ("changed_base", self._base_ledger("l12.json"), self._disp_and_agile(base_sha=unrel), _FakeGH({**self.shas, "base_sha": unrel}), "base_sha_not_ancestor"),
            ("reserved_at", self._base_ledger("l13.json", reserved_at="2026-12-28T19:00:00Z"), self._disp_and_agile(), _FakeGH(self.shas), "review_in_progress"),
            ("unknown_reason", self._base_ledger("l14.json", architect_decision={"reason": "other_hold", "head_sha": self.shas["expected_prior_round_sha"], "findings": [self.old_finding]}), self._disp_and_agile(), _FakeGH(self.shas), "ledger_hold_ineligible:other_hold"),
            ("non_ancestor_prior", self._base_ledger("l15.json"), self._disp_and_agile(head_sha=unrel, parent_sha=unrel_parent, tree_sha=unrel_tree), _FakeGH({**self.shas, "head_sha": unrel}), "prior_round_not_ancestor"),
        ]
        for label, lp, (disp, agile), gh, expected in cases:
            with self.subTest(label=label):
                res = adjudicate_pr_round_cap(
                    repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
                    enrolled=self.enrolled, gh=gh, agile=agile, ledger_path=lp, mirror_root=self.root,
                    verify_call_fn=lambda _rec: (True, ""),
                )
                self.assertFalse(res["ok"], f"{label}: {res}")
                self.assertEqual(res["reason"], expected, f"{label}: {res}")

        # Missing verifier MUST fail closed.
        lp_nv = self._base_ledger("l_nv.json")
        disp_nv, agile_nv = self._disp_and_agile()
        res_nv = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp_nv,
            enrolled=self.enrolled, gh=_FakeGH(self.shas), agile=agile_nv, ledger_path=lp_nv, mirror_root=self.root,
        )
        self.assertEqual((res_nv["ok"], res_nv["reason"]), (False, "paired_dissent_verifier_missing"))

        # Verifier mismatch (e.g. omitted finding) MUST fail closed.
        res_mm = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp_nv,
            enrolled=self.enrolled, gh=_FakeGH(self.shas), agile=agile_nv, ledger_path=lp_nv, mirror_root=self.root,
            verify_call_fn=lambda _rec: (False, "findings_mismatch"),
        )
        self.assertEqual((res_mm["ok"], res_mm["reason"]), (False, "paired_dissent_call_unverified:findings_mismatch"))

        # Newer dissent on child inside ledger dissent_history also refused.
        lp_hist = self._base_ledger("l16.json", dissent_history=[{"head_sha": self.shas["head_sha"], "findings": ["late finding"]}])
        disp, agile = self._disp_and_agile()
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self.shas), agile=agile, ledger_path=lp_hist, mirror_root=self.root,
            verify_call_fn=lambda _rec: (True, ""),
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "newer_dissent_on_head"))

    def test_agent_call_verifier_compares_normalized_findings(self) -> None:
        import http.server
        import threading

        parent = self.shas["parent_sha"]
        records = {
            "c1": {"id": "c1", "state": "done", "family": "openai", "answer": json.dumps({"head_sha": parent, "verdict": "CHANGES_REQUESTED", "regressions_or_blockers": ["Circular   wait.", "Sleep race."]})},
            "c2": {"id": "c2", "state": "done", "family": "xai", "answer": json.dumps({"head_sha": parent, "verdict": "CHANGES_REQUESTED", "findings": ["Cross-queue deadlock."]})},
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                cid = self.path.rsplit("/", 1)[-1]
                if cid not in records:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(records[cid]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            verify = _make_agent_call_verifier(f"http://127.0.0.1:{srv.server_address[1]}", "tok")
            self.assertEqual(verify({"call_id": "c1", "family": "openai", "verdict": "CHANGES_REQUESTED", "head_sha": parent, "findings": ["circular wait.", "sleep race."]}), (True, ""))
            self.assertEqual(verify({"call_id": "c2", "family": "xai", "verdict": "CHANGES_REQUESTED", "head_sha": parent, "findings": ["Cross-queue deadlock."]}), (True, ""))
            self.assertEqual(verify({"call_id": "c1", "family": "openai", "verdict": "CHANGES_REQUESTED", "head_sha": parent, "findings": ["circular wait."]}), (False, "findings_mismatch"))
            ok_404, err_404 = verify({"call_id": "missing", "family": "openai", "verdict": "CHANGES_REQUESTED", "head_sha": parent, "findings": ["x"]})
            self.assertFalse(ok_404)
            self.assertTrue(err_404.startswith("lookup_failed:"))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_dissent_history_does_not_suppress_architect_decision_finding(self) -> None:
        earlier = "Earlier finding in dissent history."
        lp = self._base_ledger(
            "l_hist_union.json",
            dissent_history=[{"head_sha": self.shas["expected_prior_round_sha"], "findings": [earlier]}],
        )
        # Receipt omits self.old_finding from architect_decision.findings
        omitted_fps = [_finding_fingerprint(earlier), _finding_fingerprint(self.f_openai), _finding_fingerprint(self.f_xai)]
        disp, agile = self._disp_and_agile(fps=omitted_fps)
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self.shas), agile=agile, ledger_path=lp, mirror_root=self.root,
            verify_call_fn=lambda _rec: (True, ""),
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "handoff_receipt_findings_mismatch"))

    def test_seat_recovery_enforces_existing_ledger_policy_paths(self) -> None:
        lp = self._base_ledger("l_pol_paths.json", policy_paths=["other.py"])
        disp, agile = self._disp_and_agile(allowed_paths=["tools/runner.py"])
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self.shas), agile=agile, ledger_path=lp, mirror_root=self.root,
            verify_call_fn=lambda _rec: (True, ""),
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "unrelated_repair_path:tools/runner.py"))

    def test_seat_recovery_rejects_intermediate_commit_outside_policy_paths(self) -> None:
        work = self.root / "work_inter"
        mirror = self.root / "sov-qa-inter.git"
        work.mkdir()
        _git(work, "init", "-b", "main")
        (work / "tools").mkdir()
        (work / "tools" / "runner.py").write_text("x = 1\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "base")
        base_sha = _git(work, "rev-parse", "HEAD")
        _git(work, "checkout", "-b", "feat/inter")
        (work / "tools" / "runner.py").write_text("x = 2\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "r1")
        r1_sha = _git(work, "rev-parse", "HEAD")
        (work / "outside.py").write_text("y = 1\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "intermediate-outside")
        parent_sha = _git(work, "rev-parse", "HEAD")
        (work / "tools" / "runner.py").write_text("x = 3\n", encoding="utf-8")
        _git(work, "add", "-A")
        _git(work, "commit", "-m", "final-inside")
        head_sha = _git(work, "rev-parse", "HEAD")
        tree_sha = _git(work, "rev-parse", "HEAD^{tree}")
        subprocess.run(["git", "clone", "--bare", str(work), str(mirror)], check=True, capture_output=True)
        shas = {"base_sha": base_sha, "expected_prior_round_sha": r1_sha, "parent_sha": parent_sha, "head_sha": head_sha, "tree_sha": tree_sha}
        lp = self._base_ledger(
            "l_inter.json",
            policy_paths=["tools/runner.py"],
            in_progress_head_sha=r1_sha,
            architect_decision={"next_owner": "architect", "reason": "seat_recovery_exhausted", "head_sha": r1_sha, "findings": [self.old_finding], "stop_automatic_calls": True},
        )
        disp, agile = self._disp_and_agile(
            prior_sha=r1_sha, parent_sha=parent_sha, head_sha=head_sha, tree_sha=tree_sha, base_sha=base_sha,
            paired=self._paired(head_sha=parent_sha), allowed_paths=["tools/runner.py"],
        )
        inter_mirror = self.root / "inter_mirror"
        inter_mirror.mkdir()
        (inter_mirror / "sov-qa.git").symlink_to(mirror)
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(shas), agile=agile, ledger_path=lp, mirror_root=inter_mirror,
            verify_call_fn=lambda _rec: (True, ""),
        )
        self.assertEqual((res["ok"], res["reason"]), (False, "unrelated_repair_path:outside.py"))

    def test_round_two_hold_does_not_claim_verified_calls_without_verifier(self) -> None:
        r2_entry: dict[str, Any] = {
            "task_key": "sovereignworks/sov-qa#141",
            "pr_key": "sovereignworks/sov-qa#141",
            "status": "awaiting_architect_decision",
            "author_login": "neon",
            "last_reviewed_sha": self.shas["expected_prior_round_sha"],
            "policy_paths": ["tools/runner.py"],
            "dissent_history": [{"head_sha": self.shas["expected_prior_round_sha"], "findings": [self.old_finding]}],
            "architect_decision": {
                "next_owner": "architect",
                "reason": "round_2_needs_more_work",
                "head_sha": self.shas["expected_prior_round_sha"],
                "findings": [self.old_finding],
                "stop_automatic_calls": True,
            },
        }
        lp = self.root / "l_r2_noverify.json"
        lp.write_text(json.dumps({"sovereignworks/sov-qa#141": r2_entry}), encoding="utf-8")
        child_sha = self.shas["parent_sha"]
        child_tree = _git(self.root / "sov-qa.git", "rev-parse", f"{child_sha}^{{tree}}")
        disp, agile = self._disp_and_agile(
            fps=[_finding_fingerprint(self.old_finding)], paired=[],
            head_sha=child_sha, tree_sha=child_tree, parent_sha=self.shas["expected_prior_round_sha"],
        )
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=141, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH({**self.shas, "head_sha": child_sha}), agile=agile, ledger_path=lp, mirror_root=self.root,
            verify_call_fn=None,
        )
        self.assertTrue(res["ok"] and res["approved"], res)
        stored = json.loads(lp.read_text(encoding="utf-8"))["sovereignworks/sov-qa#141"]
        self.assertNotIn("call_verification", stored["adjudication_history"][0])
