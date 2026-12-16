"""Synthetic zero-model tests for the shared bounded two-round review convergence rule."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sov_qa import loop as loop_mod
from sov_qa import review as review_mod
from sov_qa import review_direct as direct_mod

SHA1, SHA2, SHA3, BASE0, BASE1 = "1" * 40, "2" * 40, "3" * 40, "0" * 40, "f" * 40
ENROLLED = {"owner": "sovereignworks", "external_product_repos": ["sov-canary"], "direct_review_repos": ["sov-canary"]}
review_pr, parse_verdict_json, review_direct_pr = review_mod.review_pr, review_mod.parse_verdict_json, direct_mod.review_direct_pr


class _StubGH:
    def __init__(self, sha: str, pr_files: list[dict], *, compare_files: list[dict] | Exception | None = None, branch: str = "feat/t1", base_sha: str = BASE0) -> None:
        self.sha, self.pr_files, self.compare_files, self.branch, self.base_sha = sha, pr_files, compare_files, branch, base_sha
        self.compare_calls: list[tuple[str, str]] = []
        self.check_runs: list[dict] = []

    def get_pr(self, _o: str, _r: str, num: int) -> dict:
        return {"number": num, "title": f"PR {num}", "body": "Task", "state": "open", "draft": False, "head": {"sha": self.sha, "ref": self.branch}, "base": {"sha": self.base_sha, "ref": "main"}}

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
    def __init__(self, answers: list[dict], *, branch: str = "feat/t1", entered: threading.Event | None = None, release: threading.Event | None = None, on_call: object = None) -> None:
        self.answers, self.branch, self.entered, self.release, self.on_call = list(answers), branch, entered, release, on_call
        self.calls: list[dict] = []

    def get_attestation(self, cid: str) -> dict:
        return {"id": cid, "state": "done", "family": "google", "target_repo": "sovereignworks/sov-canary", "target_branch": self.branch, "story_id": "story-77"}

    def call_and_wait(self, payload: dict) -> dict:
        self.calls.append(dict(payload))
        if callable(self.on_call):
            self.on_call(payload)
        if self.entered is not None:
            self.entered.set()
        if self.release is not None:
            self.release.wait(timeout=5)
        ans = self.answers.pop(0) if self.answers else {"family": "anthropic", "answer": json.dumps({"verdict": "APPROVE", "summary": "OK", "findings": []})}
        return {"id": f"rev-{len(self.calls)}", "state": "done", "family": ans.get("family", "anthropic"), "answer": ans["answer"]}


def _rej(summary: str, findings: list[dict], family: str = "anthropic") -> dict:
    return {"family": family, "answer": json.dumps({"verdict": "CHANGES_REQUESTED", "summary": summary, "findings": findings})}


def _ok(summary: str = "Clean", family: str = "anthropic", findings: list[dict] | None = None) -> dict:
    return {"family": family, "answer": json.dumps({"verdict": "APPROVE", "summary": summary, "findings": findings or []})}


class TestTwoRoundReviewConvergence(unittest.TestCase):
    def test_r1_r2_delta_only_no_r3_and_approved_head_base_binding(self) -> None:
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -1,2 +1,2 @@\n+legacy_pr_only = 999\n"}]
        delta = [{"filename": "app.py", "status": "modified", "patch": "@@ -10,2 +10,3 @@\n+delta_fix = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            ledger, no_mir = Path(td) / "direct.json", Path(td) / "no-m"
            r1 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=10, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1 bug", [{"severity": "high", "issue": "Missing null check", "evidence": "app.py:10"}])]), author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="task-42")
            self.assertEqual((r1["approved"], r1["round_number"], r1["stop_automatic_calls"]), (False, 1, False))
            gh2, ag2 = _StubGH(SHA2, pr_files, compare_files=delta), _StubAgent([_rej("R2 bug", [{"severity": "high", "issue": "Edge case crash", "evidence": "app.py:11"}])])
            r2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=10, enrolled=ENROLLED, gh=gh2, agent=ag2, author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="task-42")
            self.assertEqual(gh2.compare_calls, [(SHA1, SHA2)])
            self.assertIn("delta_fix = 1", ag2.calls[0]["prompt"])
            self.assertNotIn("legacy_pr_only = 999", ag2.calls[0]["prompt"])
            self.assertEqual((r2["round_number"], r2["stop_automatic_calls"], r2["next_owner"], r2["reason"]), (2, True, "architect", "round_2_needs_more_work"))
            ag3 = _StubAgent([_ok(family="xai")])
            r3 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=99, enrolled=ENROLLED, gh=_StubGH(SHA3, pr_files, compare_files=delta, branch="feat/t2"), agent=ag3, author_family="google", ledger_path=ledger, mirror_root=no_mir, task_key="task-42", candidate_families=("xai", "openai"))
            self.assertEqual((r3["reason"], r3["stop_automatic_calls"], len(ag3.calls)), ("awaiting_architect_decision", True, 0))
            # Approved R1 stops same-head redispatch, holds on base drift, and uses exact approved_sha for changed-head R2.
            al = Path(td) / "appr.json"
            a1 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=20, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files, base_sha=BASE0), agent=_StubAgent([_ok()]), author_family="google", ledger_path=al, mirror_root=no_mir, task_key="t-appr")
            self.assertTrue(a1["approved"])
            ag_same = _StubAgent([_ok()])
            a_same = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=20, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files, base_sha=BASE0), agent=ag_same, author_family="google", ledger_path=al, mirror_root=no_mir, task_key="t-appr")
            self.assertEqual((a_same["reason"], a_same["stop_automatic_calls"], len(ag_same.calls)), ("already_approved_sha", True, 0))
            gh_chg, ag_chg = _StubGH(SHA2, pr_files, compare_files=delta, base_sha=BASE0), _StubAgent([_ok()])
            a_chg = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=20, enrolled=ENROLLED, gh=gh_chg, agent=ag_chg, author_family="google", ledger_path=al, mirror_root=no_mir, task_key="t-appr")
            self.assertEqual((a_chg["approved"], gh_chg.compare_calls), (True, [(SHA1, SHA2)]))
            self.assertNotIn("legacy_pr_only = 999", ag_chg.calls[0]["prompt"])
            dl = Path(td) / "drift.json"
            review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=21, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files, base_sha=BASE0), agent=_StubAgent([_ok()]), author_family="google", ledger_path=dl, mirror_root=no_mir, task_key="t-drift")
            ag_dr = _StubAgent([_ok()])
            a_dr = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=21, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=delta, base_sha=BASE1), agent=ag_dr, author_family="google", ledger_path=dl, mirror_root=no_mir, task_key="t-drift")
            self.assertEqual((a_dr["reason"], a_dr["escalate_to_architect"], len(ag_dr.calls)), ("base_sha_drift", True, 0))
            # Legacy ledger missing base_sha AND missing current base_sha hold on BOTH direct and author routes (0 calls).
            for route, key, fname in (("direct", "t-leg", "leg_d.json"), ("pr", "sovereignworks/sov-canary:story:story-77", "leg_p.json")):
                ll, ml = Path(td) / fname, Path(td) / f"m_{fname}"
                ll.write_text(json.dumps({key: {"status": "approved", "rounds_completed": 1, "approved_sha": SHA1, "base_sha": None}}), encoding="utf-8")
                ml.write_text(json.dumps({key: {"status": "approved", "rounds_completed": 1, "approved_sha": SHA1, "base_sha": BASE0}}), encoding="utf-8")
                ag_l, ag_m = _StubAgent([_ok()]), _StubAgent([_ok()])
                fn = (lambda gh, ag, lp, k=key: review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=22, enrolled=ENROLLED, gh=gh, agent=ag, author_family="google", ledger_path=lp, mirror_root=no_mir, task_key=k)) if route == "direct" else (lambda gh, ag, lp: review_pr(repo_slug="sovereignworks/sov-canary", pr_number=22, enrolled=ENROLLED, gh=gh, agent=ag, ledger_path=lp))
                rl, rm = fn(_StubGH(SHA2, pr_files, compare_files=delta, base_sha=BASE0), ag_l, ll), fn(_StubGH(SHA2, pr_files, compare_files=delta, base_sha=""), ag_m, ml)
                self.assertEqual((rl["reason"], rl["escalate_to_architect"], len(ag_l.calls), rm["reason"], rm["escalate_to_architect"], len(ag_m.calls)), ("base_sha_missing_requires_reconciliation", True, 0, "base_sha_missing_requires_reconciliation", True, 0))

    def test_r2_delta_completeness_truncation_and_actual_additions_scope(self) -> None:
        hunk = "@@ -10,6 +10,7 @@\n ctx10\n ctx11\n ctx12\n+add13\n ctx14\n ctx15\n"
        self.assertEqual(review_mod._changed_lines_by_file([{"filename": "x.py", "patch": hunk}])["x.py"], {13})
        inc_gh = _StubGH(SHA2, [], compare_files=[{"filename": "x.py", "patch": hunk}, {"filename": "y.py", "changes": 10}])
        self.assertEqual(review_mod._load_strict_r2_delta(inc_gh, "sovereignworks", "sov-canary", SHA1, SHA2), (None, "", "r2_delta_incomplete"))
        big_gh = _StubGH(SHA2, [], compare_files=[{"filename": "x.py", "patch": "@@ -1,1 +1,2 @@\n+" + ("a" * 120_500)}])
        self.assertEqual(review_mod._load_strict_r2_delta(big_gh, "sovereignworks", "sov-canary", SHA1, SHA2), (None, "", "r2_delta_truncated"))
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            d_l, p_l, no_mir = Path(td) / "d.json", Path(td) / "p.json", Path(td) / "no-m"
            review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=1, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing null guard", "evidence": "app.py:1"}])]), author_family="google", ledger_path=d_l, mirror_root=no_mir, task_key="t-inc")
            ag_d2 = _StubAgent([_ok()])
            rd2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=1, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=[{"filename": "app.py", "patch": hunk}, {"filename": "y.py", "changes": 10}]), agent=ag_d2, author_family="google", ledger_path=d_l, mirror_root=no_mir, task_key="t-inc")
            self.assertEqual((rd2["reason"], rd2["escalate_to_architect"], len(ag_d2.calls)), ("r2_delta_incomplete", True, 0))
            review_pr(repo_slug="sovereignworks/sov-canary", pr_number=2, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing null guard", "evidence": "app.py:1"}])]), ledger_path=p_l)
            ag_p2 = _StubAgent([_ok()])
            rp2 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=2, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=[]), agent=ag_p2, ledger_path=p_l)
            self.assertEqual((rp2["reason"], rp2["escalate_to_architect"], len(ag_p2.calls)), ("r2_delta_unavailable", True, 0))

    def test_severity_preservation_conflicts_oos_critical_and_repeated_dispute(self) -> None:
        self.assertEqual(review_mod._classify_dict_severity({"severity": "critical", "blocking": False}), ("critical", False, True))
        self.assertEqual(review_mod._classify_dict_severity({"severity": "medium", "blocking": True}), ("medium", False, True))
        p_nb = parse_verdict_json(json.dumps({"verdict": "CHANGES_REQUESTED", "summary": "Minor", "findings": [{"severity": "medium", "issue": "Refactor helper", "evidence": "app.py:4"}, {"severity": "nit", "issue": "Spacing", "evidence": "app.py:6"}]}))
        self.assertEqual((p_nb["grounded_findings"], p_nb["evidence_valid"], len(p_nb["medium_followups"]), len(p_nb["nits"])), ([], False, 1, 1))
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -10,2 +10,3 @@\n+x = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            no_mir = Path(td) / "no-m"
            # Conflicting critical blocking=false MUST NOT downgrade or approve; holds for Architect adjudication.
            r_conf = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=7, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_ok("Bad", findings=[{"severity": "critical", "blocking": False, "issue": "Auth bypass bug", "evidence": "app.py:10"}])]), author_family="google", ledger_path=Path(td) / "c.json", mirror_root=no_mir, task_key="t-conf")
            self.assertEqual((r_conf["approved"], r_conf["reason"], r_conf["escalate_to_architect"], len(r_conf["conflicting_findings"])), (False, "conflicting_severity_adjudication", True, 1))
            l_crit = Path(td) / "crit.json"
            review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=8, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Initial defect", "evidence": "app.py:10"}])]), author_family="google", ledger_path=l_crit, mirror_root=no_mir, task_key="t-crit")
            r2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=8, enrolled=ENROLLED, gh=_StubGH(SHA2, pr_files, compare_files=pr_files), agent=_StubAgent([_rej("Crit", [{"severity": "critical", "issue": "Unrelated crash in auth", "evidence": "other.py:99"}])]), author_family="google", ledger_path=l_crit, mirror_root=no_mir, task_key="t-crit")
            self.assertEqual((r2["approved"], r2["reason"], len(r2["out_of_scope_critical_findings"])), (False, "out_of_scope_critical_failure", 1))
            s1 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=9, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Prototype defect", "evidence": "app.py:10"}])]), author_family="google", ledger_path=Path(td) / "syn.json", mirror_root=no_mir, task_key="t-syn", review_profile="synthetic_prototype")
            self.assertEqual((s1["max_rounds"], s1["reason"], s1["stop_automatic_calls"]), (1, "synthetic_prototype_round_cap_reached", True))

    def test_durable_reservation_crash_reconciliation_concurrency_and_entrypoints(self) -> None:
        pr_files = [{"filename": "app.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            no_mir, d_cr, p_cr = Path(td) / "no-m", Path(td) / "d_crash.json", Path(td) / "p_crash.json"
            def _boom(ledger_file: Path, key: str):
                def _inner(_p: dict) -> None:
                    self.assertEqual(json.loads(ledger_file.read_text(encoding="utf-8"))[key]["status"], "in_progress")
                    raise RuntimeError("simulated_crash_after_dispatch")
                return _inner
            with self.assertRaises(RuntimeError):
                review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=31, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([], on_call=_boom(d_cr, "t-dcrash")), author_family="google", ledger_path=d_cr, mirror_root=no_mir, task_key="t-dcrash")
            ag_dr = _StubAgent([_ok()])
            rec_d = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=31, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=ag_dr, author_family="google", ledger_path=d_cr, mirror_root=no_mir, task_key="t-dcrash")
            self.assertEqual((rec_d["reason"], rec_d["escalate_to_architect"], len(ag_dr.calls)), ("interrupted_review_requires_reconciliation", True, 0))
            with self.assertRaises(RuntimeError):
                review_pr(repo_slug="sovereignworks/sov-canary", pr_number=32, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([], on_call=_boom(p_cr, "sovereignworks/sov-canary:story:story-77")), ledger_path=p_cr)
            ag_pr = _StubAgent([_ok()])
            rec_p = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=32, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=ag_pr, ledger_path=p_cr)
            self.assertEqual((rec_p["reason"], rec_p["escalate_to_architect"], len(ag_pr.calls)), ("interrupted_review_requires_reconciliation", True, 0))
            # Duplicate concurrent lock + real entry-point propagation (review.main, review_direct.main, loop._timed_review_pr).
            conc_l, entered, release, res1 = Path(td) / "conc.json", threading.Event(), threading.Event(), {}
            t1 = threading.Thread(target=lambda: res1.update(review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([_ok()], entered=entered, release=release), author_family="google", ledger_path=conc_l, mirror_root=no_mir, task_key="t-lock")))
            t1.start()
            self.assertTrue(entered.wait(timeout=3))
            ag2 = _StubAgent([_ok()])
            try:
                dup = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=ag2, author_family="google", ledger_path=conc_l, mirror_root=no_mir, task_key="t-lock")
                self.assertEqual((dup["reason"], len(ag2.calls)), ("duplicate_concurrent_review", 0))
            finally:
                release.set()
                t1.join(timeout=5)
            tok, enr = Path(td) / "t.txt", Path(td) / "e.json"
            tok.write_text("tok\n", encoding="utf-8")
            tok.chmod(0o600)
            enr.write_text(json.dumps(ENROLLED), encoding="utf-8")
            with mock.patch.object(direct_mod, "review_direct_pr", return_value={"approved": True}) as m_dir, mock.patch.object(review_mod, "review_pr", return_value={"approved": True}) as m_rev, mock.patch.object(loop_mod, "review_pr", return_value={"approved": True, "seats": []}) as m_lp:
                self.assertEqual((direct_mod.main(["--repo", "sovereignworks/sov-canary", "--pr", "1", "--author-family", "google", "--enrolled-repos", str(enr), "--github-token-file", str(tok), "--agent-token-file", str(tok), "--ledger-file", str(conc_l), "--task-key", "tk-1", "--expected-head-sha", SHA1, "--review-profile", "synthetic_prototype"]), review_mod.main(["--repo", "sovereignworks/sov-canary", "--pr", "1", "--enrolled-repos", str(enr), "--github-token-file", str(tok), "--agent-token-file", str(tok), "--ledger-file", str(conc_l), "--task-key", "tk-2", "--expected-head-sha", SHA2])), (0, 0))
                loop_mod._timed_review_pr({"phase_timings_s": {"review": 0.0}, "model_calls": {"review": 0}}, repo_slug="sovereignworks/sov-canary", pr_number=1, enrolled=ENROLLED, gh=_StubGH(SHA1, pr_files), agent=_StubAgent([]), agile=None, review_id=None, reviewer_id="r", ledger_path=conc_l, task_key="tk-3", expected_head_sha=SHA3, review_profile="standard")
                self.assertEqual(((m_dir.call_args.kwargs["task_key"], m_dir.call_args.kwargs["expected_head_sha"], m_dir.call_args.kwargs["ledger_path"]), (m_rev.call_args.kwargs["task_key"], m_rev.call_args.kwargs["expected_head_sha"], m_rev.call_args.kwargs["ledger_path"]), (m_lp.call_args.kwargs["task_key"], m_lp.call_args.kwargs["expected_head_sha"], m_lp.call_args.kwargs["ledger_path"])), (("tk-1", SHA1, str(conc_l)), ("tk-2", SHA2, str(conc_l)), ("tk-3", SHA3, conc_l)))
