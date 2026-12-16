"""Synthetic zero-model tests for the shared bounded two-round review convergence rule."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

from sov_qa.review import parse_verdict_json, review_pr
from sov_qa.review_direct import review_direct_pr

SHA1, SHA2, SHA3 = "1" * 40, "2" * 40, "3" * 40
ENROLLED = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"], "direct_review_repos": ["sov-canary"]}


class _StubGH:
    def __init__(self, sha: str, pr_files: list[dict], *, compare_files: list[dict] | Exception | None = None, branch: str = "feat/t1") -> None:
        self.sha, self.pr_files, self.compare_files, self.branch = sha, pr_files, compare_files, branch
        self.compare_calls: list[tuple[str, str]] = []
        self.check_runs: list[dict] = []

    def get_pr(self, _o: str, _r: str, num: int) -> dict:
        return {"number": num, "title": f"PR {num}", "body": "Task", "state": "open", "draft": False, "head": {"sha": self.sha, "ref": self.branch}, "base": {"sha": "0" * 40, "ref": "main"}}

    def get_commit(self, _o: str, _r: str, sha: str) -> dict:
        return {"sha": sha, "commit": {"message": "Author change\n\nSov-Author-Call-Id: call-a1\nSov-Story-Id: story-77\n"}}

    def list_pr_files(self, _o: str, _r: str, _n: int) -> list[str]:
        return [f["filename"] for f in self.pr_files]

    def list_pr_file_patches(self, _o: str, _r: str, _n: int) -> list[dict]:
        return list(self.pr_files)

    def compare_commits(self, _o: str, _r: str, base: str, head: str) -> list[dict]:
        self.compare_calls.append((base, head))
        if isinstance(self.compare_files, Exception):
            raise self.compare_files
        return list(self.compare_files or [])

    def create_check_run(self, _o: str, _r: str, **kw: object) -> dict:
        self.check_runs.append(dict(kw))
        return {"id": len(self.check_runs)}


class _StubAgent:
    def __init__(self, answers: list[dict], *, branch: str = "feat/t1", entered: threading.Event | None = None, release: threading.Event | None = None) -> None:
        self.answers, self.branch, self.entered, self.release = list(answers), branch, entered, release
        self.calls: list[dict] = []

    def get_attestation(self, cid: str) -> dict:
        return {"id": cid, "state": "done", "family": "google", "target_repo": "sovereignworks/sov-canary", "target_branch": self.branch, "story_id": "story-77"}

    def call_and_wait(self, payload: dict) -> dict:
        self.calls.append(dict(payload))
        if self.entered is not None:
            self.entered.set()
        if self.release is not None:
            self.release.wait(timeout=5)
        ans = self.answers.pop(0) if self.answers else {"family": "anthropic", "answer": json.dumps({"verdict": "APPROVE", "summary": "OK", "findings": []})}
        return {"id": f"rev-{len(self.calls)}", "state": "done", "family": ans.get("family", "anthropic"), "answer": ans["answer"]}


def _rej(summary: str, findings: list[dict], family: str = "anthropic") -> dict:
    return {"family": family, "answer": json.dumps({"verdict": "CHANGES_REQUESTED", "summary": summary, "findings": findings})}


def _ok(summary: str = "Clean", family: str = "anthropic") -> dict:
    return {"family": family, "answer": json.dumps({"verdict": "APPROVE", "summary": summary, "findings": []})}


class TestTwoRoundReviewConvergence(unittest.TestCase):
    def test_direct_and_author_r1_r2_delta_only_and_no_r3_across_pr_or_model(self) -> None:
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -1,2 +1,2 @@\n+legacy_pr_only = 999\n"}]
        delta = [{"filename": "app.py", "status": "modified", "patch": "@@ -10,2 +10,3 @@\n+delta_fix = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "direct.json"
            no_mir = Path(td) / "no-mirrors"
            ag1 = _StubAgent([_rej("R1 bug", [{"severity": "high", "issue": "Missing null check", "evidence": "app.py:10"}])])
            r1 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=10, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=ag1, author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="task-42")
            self.assertEqual((r1["approved"], r1["round_number"], r1["stop_automatic_calls"]), (False, 1, False))
            gh2 = _StubGH(SHA2, pr_files, compare_files=delta)
            ag2 = _StubAgent([_rej("R2 bug", [{"severity": "high", "issue": "Edge case crash", "evidence": "app.py:11"}])])
            r2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=10, enrolled=ENROLLED, gh=gh2, agent=ag2, author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="task-42")
            self.assertEqual(gh2.compare_calls, [(SHA1, SHA2)])
            self.assertIn("ROUND 2 DELTA-ONLY REVIEW", ag2.calls[0]["prompt"])
            self.assertIn("delta_fix = 1", ag2.calls[0]["prompt"])
            self.assertNotIn("legacy_pr_only = 999", ag2.calls[0]["prompt"])
            self.assertEqual((r2["round_number"], r2["stop_automatic_calls"], r2["escalate_to_architect"], r2["next_owner"], r2["reason"]), (2, True, True, "architect", "round_2_needs_more_work"))
            # R3 on a brand new PR/branch and different model family fails closed BEFORE model call.
            ag3 = _StubAgent([_ok(family="xai")])
            r3 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=99, enrolled=ENROLLED, gh=_StubGH(SHA3, pr_files, compare_files=delta, branch="feat/t2"), agent=ag3, author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="task-42", candidate_families=("xai", "openai"))
            self.assertEqual((r3["approved"], r3["reason"], r3["stop_automatic_calls"], len(ag3.calls)), (False, "awaiting_architect_decision", True, 0))
            # Author/sprint path (`review_pr`): R1->R2 approval preserves dissent; separate story R1->R2 reject blocks R3 across PRs.
            pr_ledger, pr_ledger2 = Path(td) / "pr.json", Path(td) / "pr2.json"
            p1 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=11, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1 bug", [{"severity": "high", "issue": "Bad return value", "evidence": "app.py:10"}])]), ledger_path=pr_ledger)
            self.assertEqual((p1["approved"], p1["round_number"]), (False, 1))
            p2 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=11, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=delta), agent=_StubAgent([_ok("Fixed")]), ledger_path=pr_ledger)
            self.assertEqual((p2["approved"], p2["round_number"]), (True, 2))
            saved = json.loads(pr_ledger.read_text(encoding="utf-8"))["sovereignworks/sov-canary:story:story-77"]
            self.assertEqual((saved["status"], len(saved["dissent_history"])), ("approved", 2))
            review_pr(repo_slug="sovereignworks/sov-canary", pr_number=12, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Null deref in init", "evidence": "app.py:10"}])]), ledger_path=pr_ledger2)
            pr_r2 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=12, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=delta), agent=_StubAgent([_rej("R2", [{"severity": "high", "issue": "Overflow on retry", "evidence": "app.py:11"}])]), ledger_path=pr_ledger2)
            self.assertEqual((pr_r2["reason"], pr_r2["stop_automatic_calls"]), ("round_2_needs_more_work", True))
            ag_pr3 = _StubAgent([_ok(family="xai")], branch="feat/t2")
            pr_r3 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=88, enrolled=ENROLLED, gh=_StubGH(SHA3, pr_files, compare_files=delta, branch="feat/t2"), agent=ag_pr3, ledger_path=pr_ledger2, candidate_families=("xai", "openai"))
            self.assertEqual((pr_r3["reason"], pr_r3["stop_automatic_calls"], len(ag_pr3.calls)), ("awaiting_architect_decision", True, 0))

    def test_r2_delta_unavailable_stops_before_model_call_without_cumulative_fallback(self) -> None:
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            d_ledger, p_ledger, no_mir = Path(td) / "d.json", Path(td) / "p.json", Path(td) / "no-m"
            rd1 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=1, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing null guard", "evidence": "app.py:1"}])]), author_family="google", ledger_path=d_ledger, mirror_root=no_mir, task_key="t-delta")
            self.assertEqual((rd1["approved"], rd1["round_number"]), (False, 1))
            ag_d2 = _StubAgent([_ok()])
            rd2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=1, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=RuntimeError("compare_500")), agent=ag_d2, author_family="google", ledger_path=d_ledger, mirror_root=no_mir, task_key="t-delta")
            self.assertEqual((rd2["reason"], rd2["stop_automatic_calls"], rd2["escalate_to_architect"], len(ag_d2.calls)), ("r2_delta_unavailable", True, True, 0))
            rp1 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=2, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing null guard", "evidence": "app.py:1"}])]), ledger_path=p_ledger)
            self.assertEqual((rp1["approved"], rp1["round_number"]), (False, 1))
            ag_p2 = _StubAgent([_ok()])
            rp2 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=2, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=[]), agent=ag_p2, ledger_path=p_ledger)
            self.assertEqual((rp2["reason"], rp2["stop_automatic_calls"], rp2["escalate_to_architect"], len(ag_p2.calls)), ("r2_delta_unavailable", True, True, 0))

    def test_repeated_dispute_and_synthetic_prototype_one_round_cap(self) -> None:
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -10,2 +10,3 @@\n+x = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            l_rep, l_syn, no_mir = Path(td) / "rep.json", Path(td) / "syn.json", Path(td) / "no-m"
            review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=3, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing guard clause", "evidence": "app.py:10"}])]), author_family="google", ledger_path=l_rep, mirror_root=no_mir, task_key="t-rep")
            r2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=3, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=pr_files), agent=_StubAgent([_rej("R2", [{"severity": "high", "issue": "Missing guard clause", "evidence": "app.py:11"}])]), author_family="google", ledger_path=l_rep, mirror_root=no_mir, task_key="t-rep")
            self.assertEqual((r2["repeated_dispute"], r2["reason"], r2["escalate_to_architect"]), (True, "repeated_dispute", True))
            s1 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=4, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Prototype defect", "evidence": "app.py:10"}])]), author_family="google", ledger_path=l_syn, mirror_root=no_mir, task_key="t-syn", review_profile="synthetic_prototype")
            self.assertEqual((s1["max_rounds"], s1["reason"], s1["stop_automatic_calls"], s1["escalate_to_architect"]), (1, "synthetic_prototype_round_cap_reached", True, True))
            ag_s2 = _StubAgent([_ok()])
            s2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=4, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=pr_files), agent=ag_s2, author_family="google", ledger_path=l_syn, mirror_root=no_mir, task_key="t-syn", review_profile="synthetic_prototype")
            self.assertEqual((s2["reason"], len(ag_s2.calls)), ("awaiting_architect_decision", 0))

    def test_duplicate_concurrent_review_and_stale_head_blocked_before_model_call(self) -> None:
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            ledger, no_mir = Path(td) / "conc.json", Path(td) / "no-m"
            ag_stale = _StubAgent([_ok()])
            stale = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=5, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=ag_stale, author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="t-stale", expected_head_sha="9" * 40)
            self.assertEqual((stale["reason"], stale["stop_automatic_calls"], len(ag_stale.calls)), ("stale_head_evidence", True, 0))
            entered, release, res1 = threading.Event(), threading.Event(), {}
            ag1 = _StubAgent([_ok()], entered=entered, release=release)
            t1 = threading.Thread(target=lambda: res1.update(review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=ag1, author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="t-lock")))
            t1.start()
            self.assertTrue(entered.wait(timeout=3))
            ag2 = _StubAgent([_ok()])
            try:
                dup = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=ag2, author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="t-lock")
                self.assertEqual((dup["reason"], dup["stop_automatic_calls"], len(ag2.calls)), ("duplicate_concurrent_review", True, 0))
            finally:
                release.set()
                t1.join(timeout=5)
            self.assertTrue(res1.get("approved"))

    def test_severity_taxonomy_legacy_compat_and_preserved_out_of_scope_critical(self) -> None:
        parsed_nonblock = parse_verdict_json(json.dumps({"verdict": "CHANGES_REQUESTED", "summary": "Minor", "findings": [{"severity": "medium", "issue": "Refactor helper", "evidence": "app.py:4"}, {"severity": "low", "issue": "Rename var", "evidence": "app.py:5"}, {"severity": "nit", "issue": "Spacing", "evidence": "app.py:6"}]}))
        self.assertEqual((parsed_nonblock["grounded_findings"], parsed_nonblock["evidence_valid"], len(parsed_nonblock["medium_followups"]), len(parsed_nonblock["nits"])), ([], False, 1, 2))
        parsed_ok_med = parse_verdict_json(json.dumps({"verdict": "APPROVE", "summary": "Good with follow-up", "findings": [{"severity": "medium", "issue": "Extract helper", "evidence": "app.py:4"}]}))
        self.assertEqual((parsed_ok_med["verdict"], parsed_ok_med["evidence_valid"], len(parsed_ok_med["medium_followups"])), ("APPROVE", True, 1))
        parsed_legacy = parse_verdict_json(json.dumps({"verdict": "CHANGES_REQUESTED", "summary": "Legacy", "findings": [{"severity": "blocker", "issue": "Data loss", "evidence": "app.py:7"}, {"severity": "medium", "blocking": True, "issue": "Broken contract", "evidence": "app.py:8"}]}))
        self.assertEqual((parsed_legacy["verdict"], len(parsed_legacy["grounded_findings"])), ("CHANGES_REQUESTED", 2))
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -10,2 +10,3 @@\n+x = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            ledger, no_mir = Path(td) / "crit.json", Path(td) / "no-m"
            review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=7, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Initial bug", "evidence": "app.py:10"}])]), author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="t-crit")
            r2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=7, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=pr_files), agent=_StubAgent([_rej("Crit", [{"severity": "critical", "issue": "Unrelated crash in auth", "evidence": "other.py:99"}])]), author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="t-crit")
            self.assertEqual((r2["approved"], r2["reason"], r2["escalate_to_architect"]), (False, "out_of_scope_critical_failure", True))
            self.assertEqual(len(r2["out_of_scope_critical_findings"]), 1)
            self.assertIn("other.py:99", r2["architect_decision"]["out_of_scope_critical_findings"][0])
