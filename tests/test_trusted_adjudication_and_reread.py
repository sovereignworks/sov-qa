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
from sov_qa.policy import is_protected_path
from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.review_direct import MAX_STALE_HEAD_REREADS, _fetch_pr_with_head_reread
from tests._adjudication_fixtures import _FakeAgile, _FakeGH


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
            "policy_paths": ["tools/runner.py"],
            "trusted_origin_author": "neon",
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
        resolved_fingerprints: list[str] | None = None,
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
            "resolved_fingerprints": (
                resolved_fingerprints if resolved_fingerprints is not None else [_finding_fingerprint(f) for f in self.findings]
            ),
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
            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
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
            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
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
                mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
            )
        self.assertEqual(len(gh.posted_checks), 1)
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=enrolled, gh=gh, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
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
            ("caller_omits_required_test", self._disp(ci_required_checks=[{"name": "gate-guard", "id": 101}]), _FakeGH(self.shas, checks=[{"id": 101, "name": "gate-guard", "app_id": 15368, "status": "completed", "conclusion": "success"}]), good_agile, "required_ci_check_not_green:test"),
            ("untrusted_adjudicator", self._disp(adjudicator="neon"), _FakeGH(self.shas), good_agile, "untrusted_adjudicator"),
            ("tree_mismatch", self._disp(tree_sha="a" * 40), _FakeGH(self.shas), _FakeAgile([self._handoff_row()]), "handoff_body_ref_mismatch:tree_sha"),
            ("missing_finding", self._disp(resolved_findings=[{"finding": self.findings[0], "status": "resolved"}]), _FakeGH(self.shas), good_agile, "unresolved_findings"),
            ("new_findings_open", self._disp(no_new_findings=False), _FakeGH(self.shas), good_agile, "new_findings_not_cleared"),
            ("hold_label", self._disp(), _FakeGH(self.shas, labels=[{"name": "hold"}]), good_agile, "hold_label_present"),
            ("protected_unapproved", self._disp(), _FakeGH(self.shas, files=["sov_qa/adjudication.py"]), good_agile, "protected_approval_required"),
            ("receipt_missing_finding_fp", self._disp(), _FakeGH(self.shas), _FakeAgile([self._handoff_row(resolved_fingerprints=[_finding_fingerprint(self.findings[0])])]), "handoff_receipt_findings_mismatch"),
            ("self_adjudication_origin", self._disp(), _FakeGH(self.shas), good_agile, "self_adjudication_forbidden"),
        )
        for name, disp, gh, agile, needle in cases:
            with self.subTest(case=name):
                orig_led = json.loads(self.ledger.read_text(encoding="utf-8"))
                origin = "sovworks_architect" if name == "self_adjudication_origin" else "neon"
                if name == "self_adjudication_origin":
                    for k in (self.task_key, self.pr_key):
                        orig_led[k]["trusted_origin_author"] = "sovworks_architect"
                    self.ledger.write_text(json.dumps(orig_led), encoding="utf-8")
                try:
                    res = adjudicate_pr_round_cap(
                        repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=disp,
                        enrolled=enrolled, gh=gh, agile=agile, ledger_path=self.ledger,
                        mirror_root=self.mirror_root, task_key=self.task_key,
                        trusted_origin_author=origin,
                    )
                    self.assertFalse(res["ok"] or res["approved"])
                    self.assertIn(needle, res["reason"])
                    self.assertEqual(gh.posted_checks, [])
                finally:
                    if name == "self_adjudication_origin":
                        for k in (self.task_key, self.pr_key):
                            orig_led[k]["trusted_origin_author"] = "neon"
                        self.ledger.write_text(json.dumps(orig_led), encoding="utf-8")

        # Missing origin author identity fails closed (both PR user and ledger origin absent).
        class _NoUserGH(_FakeGH):
            def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
                d = super().get_pr(owner, repo, number)
                d.pop("user", None)
                return d
        saved_led = json.loads(self.ledger.read_text(encoding="utf-8"))
        no_orig_led = json.loads(self.ledger.read_text(encoding="utf-8"))
        for k in (self.task_key, self.pr_key):
            no_orig_led[k].pop("trusted_origin_author", None)
        self.ledger.write_text(json.dumps(no_orig_led), encoding="utf-8")
        try:
            gh_nouser = _NoUserGH(self.shas)
            res_nouser = adjudicate_pr_round_cap(
                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
                enrolled=enrolled, gh=gh_nouser, agile=good_agile, ledger_path=self.ledger,
                mirror_root=self.mirror_root, task_key=self.task_key,
            )
            self.assertFalse(res_nouser["ok"])
            self.assertEqual(res_nouser["reason"], "author_identity_missing")
        finally:
            self.ledger.write_text(json.dumps(saved_led), encoding="utf-8")

        # Protected file with exact-head @markcromwell approval passes (narrow missing-receipt fallback).
        gh_ok = _FakeGH(self.shas, files=["sov_qa/adjudication.py"], reviews=[{"state": "APPROVED", "commit_id": self.shas["head_sha"], "user": {"login": "markcromwell"}}])
        res_ok = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117,
            disposition=self._disp(resolved_findings=[_finding_fingerprint(f) for f in self.findings]),
            enrolled=enrolled, gh=gh_ok, agile=good_agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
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
            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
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
            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
        )
        self.assertFalse(res_bad["ok"] or res_bad["approved"])
        self.assertIn("unrelated_repair_path:tools/runner.py", res_bad["reason"])
        self.assertEqual(gh2.posted_checks, [])

    def test_workflow_no_ci_contract_latest_check_and_missing_policy_paths(self) -> None:
        # 1. Missing policy_paths fails closed (no silent skip).
        no_pp_ledger = self.td / "ledger_nopp.json"
        entry = json.loads(self.ledger.read_text(encoding="utf-8"))[self.task_key]
        entry.pop("policy_paths", None)
        no_pp_ledger.write_text(json.dumps({self.task_key: entry, self.pr_key: entry}), encoding="utf-8")
        gh_nopp = _FakeGH(self.shas)
        res_nopp = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled={"sovereignworks/sov-qa": {}}, gh=gh_nopp, agile=_FakeAgile([self._handoff_row()]),
            ledger_path=no_pp_ledger, mirror_root=self.mirror_root, task_key=self.task_key,
            trusted_origin_author="neon",
        )
        self.assertFalse(res_nopp["ok"])
        self.assertEqual(res_nopp["reason"], "prior_policy_paths_missing")

        # 2. Superseded green check followed by newer failure is rejected; wrong app/sha ignored.
        superseded_checks = [
            {"id": 101, "name": "gate-guard", "status": "completed", "conclusion": "success", "completed_at": "2026-12-23T10:00:00Z", "head_sha": self.shas["head_sha"], "app_id": 15368},
            {"id": 102, "name": "test", "status": "completed", "conclusion": "success", "completed_at": "2026-12-23T10:00:00Z", "head_sha": self.shas["head_sha"], "app_id": 15368},
            {"id": 103, "name": "test", "status": "completed", "conclusion": "failure", "completed_at": "2026-12-23T10:05:00Z", "head_sha": self.shas["head_sha"], "app_id": 15368},
            {"id": 104, "name": "test", "status": "completed", "conclusion": "success", "completed_at": "2026-12-23T10:10:00Z", "head_sha": self.shas["head_sha"], "app_id": 99999},
        ]
        res_sup = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled={"sovereignworks/sov-qa": {}}, gh=_FakeGH(self.shas, checks=superseded_checks),
            agile=_FakeAgile([self._handoff_row()]), ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertFalse(res_sup["ok"])
        self.assertEqual(res_sup["reason"], "required_ci_check_not_green:test")

        # 2b. Newer queued run with empty completed_at supersedes older green; app_id=None rejected.
        pending_checks = [
            {"id": 101, "name": "gate-guard", "app_id": 15368, "status": "completed", "conclusion": "success", "completed_at": "2026-12-23T12:00:00Z"},
            {"id": 1, "name": "test", "app_id": 15368, "status": "completed", "conclusion": "success", "completed_at": "2026-12-23T12:00:00Z"},
            {"id": 2, "name": "test", "app_id": 15368, "status": "queued", "conclusion": "", "completed_at": ""},
        ]
        res_pend = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled={"sovereignworks/sov-qa": {}}, gh=_FakeGH(self.shas, checks=pending_checks),
            agile=_FakeAgile([self._handoff_row()]), ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertFalse(res_pend["ok"])
        self.assertEqual(res_pend["reason"], "required_ci_check_not_green:test")

        no_app_checks = [
            {"id": 101, "name": "gate-guard", "app_id": 15368, "status": "completed", "conclusion": "success"},
            {"id": 102, "name": "test", "app_id": None, "status": "completed", "conclusion": "success"},
        ]
        res_noapp = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled={"sovereignworks/sov-qa": {}}, gh=_FakeGH(self.shas, checks=no_app_checks),
            agile=_FakeAgile([self._handoff_row()]), ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertFalse(res_noapp["ok"])
        self.assertEqual(res_noapp["reason"], "required_ci_check_not_green:test")

        # 3. sov-workflow (no Actions CI) dry-run passes ONLY with receipt-bound evidence_sha256.
        wf_root = self.td / "wf_mirrors"
        _, wf_shas = _make_pr_mirror(wf_root)
        wf_git = wf_root / "sov-workflow.git"
        wf_git.parent.mkdir(exist_ok=True)
        (wf_root / "sov-qa.git").rename(wf_git)
        wf_key = "sovereignworks/sov-workflow#51"
        wf_ledger = self.td / "wf_ledger.json"
        wf_entry = {
            "task_key": wf_key, "pr_key": wf_key, "status": "awaiting_architect_decision",
            "author_family": "google", "attempts": 2, "rounds_completed": 2, "max_rounds": 2,
            "base_sha": wf_shas["base_sha"], "base_ref": "main", "last_reviewed_sha": wf_shas["r2_sha"],
            "policy_paths": ["tools/runner.py"],
            "rejected_sha": wf_shas["r2_sha"], "rejected_shas": [wf_shas["r1_sha"], wf_shas["r2_sha"]],
            "findings": self.findings, "finding_fingerprints": [_finding_fingerprint(f) for f in self.findings],
            "dissent_history": [
                {"round": 1, "head_sha": wf_shas["r1_sha"], "approved": False, "findings": ["r1"]},
                {"round": 2, "head_sha": wf_shas["r2_sha"], "approved": False, "findings": self.findings},
            ],
            "architect_decision": {"reason": "round_2_needs_more_work", "prior_sha": wf_shas["r2_sha"], "stop_automatic_calls": True},
            "alias_keys": [wf_key],
        }
        wf_ledger.write_text(json.dumps({wf_key: wf_entry}), encoding="utf-8")
        ev_good = {"passed": 15, "failed": 0, "command": "unittest tests/test_shared_event_queue.py", "head_sha": wf_shas["head_sha"], "evidence_sha256": "a" * 64}
        wf_receipt = {
            "schema": "sov-qa.adjudication/1", "verdict": "APPROVE", "repo": "sovereignworks/sov-workflow",
            "pr_number": 51, "task_key": wf_key, "head_sha": wf_shas["head_sha"], "tree_sha": wf_shas["tree_sha"],
            "base_sha": wf_shas["base_sha"], "parent_sha": wf_shas["r2_sha"],
            "expected_prior_round_sha": wf_shas["r2_sha"], "no_new_findings": True,
            "resolved_fingerprints": [_finding_fingerprint(f) for f in self.findings],
            "test_evidence": ev_good,
        }
        wf_agile = _FakeAgile([{
            "id": "wf-h1", "sender_id": "sovworks_architect", "recipient": "sovworks-review",
            "ref_id": "adjudication:sovereignworks/sov-workflow#51", "body": json.dumps(wf_receipt, separators=(",", ":")),
        }])
        wf_disp = {
            "schema_version": 1, "verdict": "APPROVE", "handoff_id": "wf-h1", "adjudicator": "sovworks_architect",
            "repo": "sovereignworks/sov-workflow", "pr_number": 51, "task_key": wf_key,
            "head_sha": wf_shas["head_sha"], "tree_sha": wf_shas["tree_sha"], "base_sha": wf_shas["base_sha"],
            "parent_sha": wf_shas["r2_sha"], "expected_prior_round_sha": wf_shas["r2_sha"], "no_new_findings": True,
            "resolved_findings": [_finding_fingerprint(f) for f in self.findings], "test_evidence": ev_good,
            "ci_required_checks": [],
        }
        wf_data = json.loads(wf_ledger.read_text(encoding="utf-8"))
        wf_data[wf_key]["trusted_origin_author"] = "neon"
        wf_ledger.write_text(json.dumps(wf_data), encoding="utf-8")
        wf_gh = _FakeGH(wf_shas, checks=[])
        res_dry = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-workflow", pr_number=51, disposition=wf_disp,
            enrolled={"owner": "sovereignworks", "external_product_repos": ["sov-workflow"]},
            gh=wf_gh, agile=wf_agile, ledger_path=wf_ledger, mirror_root=wf_root, task_key=wf_key,
            dry_run=True, trusted_origin_author="neon",
        )
        self.assertTrue(res_dry["ok"] and res_dry["approved"] and res_dry["dry_run"], res_dry)
        self.assertEqual(wf_gh.posted_checks, [])
        self.assertEqual(json.loads(wf_ledger.read_text(encoding="utf-8"))[wf_key]["status"], "awaiting_architect_decision")

        # Missing evidence_sha256 fails closed on no-CI repo.
        ev_nodig = {k: v for k, v in ev_good.items() if k != "evidence_sha256"}
        wf_receipt_nodig = {**wf_receipt, "test_evidence": ev_nodig}
        wf_agile_nodig = _FakeAgile([{
            "id": "wf-h1", "sender_id": "sovworks_architect", "recipient": "sovworks-review",
            "ref_id": "adjudication:sovereignworks/sov-workflow#51", "body": json.dumps(wf_receipt_nodig, separators=(",", ":")),
        }])
        res_nodig = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-workflow", pr_number=51, disposition={**wf_disp, "test_evidence": ev_nodig},
            enrolled={"owner": "sovereignworks", "external_product_repos": ["sov-workflow"]},
            gh=wf_gh, agile=wf_agile_nodig, ledger_path=wf_ledger, mirror_root=wf_root, task_key=wf_key, dry_run=True,
        )
        self.assertFalse(res_nodig["ok"])
        self.assertEqual(res_nodig["reason"], "handoff_receipt_test_evidence_invalid")

        # Extra enrolled required_checks on sov-workflow are still enforced against live CI.
        res_extra = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-workflow", pr_number=51, disposition=wf_disp,
            enrolled={"sovereignworks/sov-workflow": {"required_checks": ["custom-ci"]}},
            gh=wf_gh, agile=wf_agile, ledger_path=wf_ledger, mirror_root=wf_root, task_key=wf_key, dry_run=True,
        )
        self.assertFalse(res_extra["ok"])
        self.assertEqual(res_extra["reason"], "required_ci_check_not_green:custom-ci")

    def test_bot_origin_alias_self_adjudication_and_readonly_v3_gate(self) -> None:
        enrolled = {"sovereignworks/sov-qa": {}}
        agile = _FakeAgile([self._handoff_row()])

        # (a1) Bot-only submitter (sovworks-builder[bot]) without trusted origin fails closed with 0 writes.
        saved_led = json.loads(self.ledger.read_text(encoding="utf-8"))
        no_orig = json.loads(self.ledger.read_text(encoding="utf-8"))
        for k in (self.task_key, self.pr_key):
            no_orig[k].pop("trusted_origin_author", None)
        self.ledger.write_text(json.dumps(no_orig), encoding="utf-8")
        gh_bot = _FakeGH(self.shas)
        res_bot = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=enrolled, gh=gh_bot, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key,
        )
        self.assertFalse(res_bot["ok"] or res_bot["approved"])
        self.assertEqual(res_bot["reason"], "author_identity_missing")
        self.assertEqual(gh_bot.posted_checks, [])

        # (a2) Alias self-adjudication (architect vs sovworks_architect) fails closed with 0 writes.
        alias_led = json.loads(json.dumps(saved_led))
        for k in (self.task_key, self.pr_key):
            alias_led[k]["trusted_origin_author"] = "architect"
        self.ledger.write_text(json.dumps(alias_led), encoding="utf-8")
        gh_alias = _FakeGH(self.shas)
        res_alias = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
            enrolled=enrolled, gh=gh_alias, agile=agile, ledger_path=self.ledger,
            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="architect",
        )
        self.assertFalse(res_alias["ok"] or res_alias["approved"])
        self.assertEqual(res_alias["reason"], "self_adjudication_forbidden")
        self.assertEqual(gh_alias.posted_checks, [])
        self.ledger.write_text(json.dumps(saved_led), encoding="utf-8")

        # (b1) dry_run=True on protected v3-approved PR performs ZERO check-run writes.
        v3_ok = {
            "ok": True, "policy_class": "B", "protected_blob_digest": "d" * 64,
            "reason": "policy_v3_architect_approved", "approved_by": "sovworks_architect",
        }
        with patch("sov_qa.adjudication.evaluate_v3_policy_gate", return_value=v3_ok):
            gh_dry = _FakeGH(self.shas, files=["sov_qa/adjudication.py"])
            res_dry = adjudicate_pr_round_cap(
                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
                enrolled=enrolled, gh=gh_dry, agile=agile, ledger_path=self.ledger,
                mirror_root=self.mirror_root, task_key=self.task_key,
                dry_run=True, trusted_origin_author="neon",
            )
            self.assertTrue(res_dry["ok"] and res_dry["dry_run"], res_dry)
            self.assertEqual(gh_dry.posted_checks, [])

            # (b2) Rejected path (self-adjudication / missing origin / bad findings) performs ZERO writes.
            for label, disp_ov, origin, expected in (
                ("missing_origin", {}, "", "missing_or_bot_pr_author_id"),
                ("self_alias", {}, "architect", "self_adjudication_forbidden"),
                ("unresolved_findings", {"resolved_findings": []}, "neon", "unresolved_findings"),
            ):
                with self.subTest(rejected=label):
                    gh_rej = _FakeGH(self.shas, files=["sov_qa/adjudication.py"])
                    if label == "missing_origin":
                        with patch("sov_qa.adjudication.evaluate_v3_policy_gate", return_value={"ok": False, "reason": "missing_or_bot_pr_author_id"}):
                            res_rej = adjudicate_pr_round_cap(
                                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(**disp_ov),
                                enrolled=enrolled, gh=gh_rej, agile=agile, ledger_path=self.ledger,
                                mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author=origin,
                            )
                    elif label == "self_alias":
                        cur_led = json.loads(self.ledger.read_text(encoding="utf-8"))
                        orig_copy = json.loads(json.dumps(cur_led))
                        for k in (self.task_key, self.pr_key):
                            cur_led[k]["trusted_origin_author"] = "architect"
                        self.ledger.write_text(json.dumps(cur_led), encoding="utf-8")
                        try:
                            res_rej = adjudicate_pr_round_cap(
                                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(**disp_ov),
                                enrolled=enrolled, gh=gh_rej, agile=agile, ledger_path=self.ledger,
                                mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author=origin,
                            )
                        finally:
                            self.ledger.write_text(json.dumps(orig_copy), encoding="utf-8")
                    else:
                        res_rej = adjudicate_pr_round_cap(
                            repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(**disp_ov),
                            enrolled=enrolled, gh=gh_rej, agile=agile, ledger_path=self.ledger,
                            mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author=origin,
                        )
                    self.assertFalse(res_rej["ok"] or res_rej["approved"])
                    self.assertIn(expected, res_rej["reason"])
                    self.assertEqual(gh_rej.posted_checks, [])

            # (b3) Non-dry approved path publishes policy check only after all checks pass.
            gh_pub = _FakeGH(self.shas, files=["sov_qa/adjudication.py"])
            res_pub = adjudicate_pr_round_cap(
                repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
                enrolled=enrolled, gh=gh_pub, agile=agile, ledger_path=self.ledger,
                mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
            )
            self.assertTrue(res_pub["ok"] and res_pub["approved"], res_pub)
            self.assertEqual(len(gh_pub.posted_checks), 2)
            self.assertEqual(gh_pub.posted_checks[1]["name"], REVIEW_CHECK_NAME)

        # (b4) Failed non-missing v3 decisions NEVER fall back to legacy @markcromwell approval.
        legacy_reviews = [{"state": "APPROVED", "commit_id": self.shas["head_sha"], "user": {"login": "markcromwell"}}]
        for bad_reason in (
            "policy_receipt_revoked_by:markcromwell",
            "cooling_off_active:3600s",
            "policy_receipt_ref_or_blob_mismatch",
            "missing_distinct_pair:policy_receipt_revoked_by:markcromwell",
        ):
            with (
                self.subTest(v3_fail=bad_reason),
                patch("sov_qa.adjudication.evaluate_v3_policy_gate", return_value={"ok": False, "reason": bad_reason}),
            ):
                gh_fb = _FakeGH(self.shas, files=["sov_qa/adjudication.py"], reviews=legacy_reviews)
                res_fb = adjudicate_pr_round_cap(
                    repo_slug="sovereignworks/sov-qa", pr_number=117, disposition=self._disp(),
                    enrolled=enrolled, gh=gh_fb, agile=agile, ledger_path=self.ledger,
                    mirror_root=self.mirror_root, task_key=self.task_key, trusted_origin_author="neon",
                )
                self.assertFalse(res_fb["ok"] or res_fb["approved"])
                self.assertEqual(res_fb["reason"], bad_reason)
                self.assertEqual(gh_fb.posted_checks, [])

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
