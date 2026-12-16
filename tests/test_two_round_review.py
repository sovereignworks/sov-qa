"""Synthetic zero-model tests for the shared bounded two-round review convergence rule."""
from __future__ import annotations

import json
import os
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
        self.sha, self.pr_files, self.compare_files, self.branch, self.base_sha, self.compare_calls, self.check_runs = sha, pr_files, compare_files, branch, base_sha, [], []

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
        self.answers, self.branch, self.entered, self.release, self.on_call, self.calls = list(answers), branch, entered, release, on_call, []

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
    def test_r1_r2_delta_completeness_truncation_and_approved_head_base_binding(self) -> None:
        pf = [{"filename": "app.py", "status": "modified", "patch": "@@ -1,2 +1,2 @@\n+legacy_pr_only = 999\n"}]
        delta = [{"filename": "app.py", "status": "modified", "patch": "@@ -10,2 +10,3 @@\n+delta_fix = 1\n"}]
        hunk = "@@ -10,6 +10,7 @@\n ctx10\n ctx11\n ctx12\n+add13\n ctx14\n ctx15\n"
        self.assertEqual((review_mod._changed_lines_by_file([{"filename": "x.py", "patch": hunk}])["x.py"], review_mod._load_strict_r2_delta(_StubGH(SHA2, [], compare_files=[{"filename": "x.py", "patch": hunk}, {"filename": "y.py", "changes": 10}]), "sovereignworks", "sov-canary", SHA1, SHA2)[2], review_mod._load_strict_r2_delta(_StubGH(SHA2, [], compare_files=[{"filename": "x.py", "patch": "@@ -1,1 +1,2 @@\n+" + ("a" * 120_500)}]), "sovereignworks", "sov-canary", SHA1, SHA2)[2]), ({13}, "r2_delta_incomplete", "r2_delta_truncated"))
        with tempfile.TemporaryDirectory() as td:
            nm = Path(td) / "no-m"
            rdir = lambda pr, gh, ag, lp, tk, **kw: review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=pr, enrolled=ENROLLED, gh=gh, agent=ag, author_family="google", ledger_path=lp, mirror_root=nm, task_key=tk, **kw)
            ledger = Path(td) / "direct.json"
            r1 = rdir(10, _StubGH(SHA1, pf), _StubAgent([_rej("R1 bug", [{"severity": "high", "issue": "Missing null check", "evidence": "app.py:10"}])]), ledger, "task-42")
            gh2, ag2 = _StubGH(SHA2, pf, compare_files=delta), _StubAgent([_rej("R2 bug", [{"severity": "high", "issue": "Edge case crash", "evidence": "app.py:11"}])])
            r2 = rdir(10, gh2, ag2, ledger, "task-42")
            ag3 = _StubAgent([_ok(family="xai")])
            r3 = rdir(99, _StubGH(SHA3, pf, compare_files=delta, branch="feat/t2"), ag3, ledger, "task-42", candidate_families=("xai", "openai"))
            self.assertEqual((r1["approved"], r1["round_number"], gh2.compare_calls, "delta_fix = 1" in ag2.calls[0]["prompt"], "legacy_pr_only = 999" in ag2.calls[0]["prompt"], r2["round_number"], r2["stop_automatic_calls"], r2["next_owner"], r2["reason"], r3["reason"], len(ag3.calls)), (False, 1, [(SHA1, SHA2)], True, False, 2, True, "architect", "round_2_needs_more_work", "awaiting_architect_decision", 0))
            # Approved R1 stops same-head redispatch, holds on base drift, uses exact approved_sha for changed-head R2, and fails closed on missing/incomplete delta.
            al, dl, inc_l, p_l = Path(td) / "appr.json", Path(td) / "drift.json", Path(td) / "d.json", Path(td) / "p.json"
            a1 = rdir(20, _StubGH(SHA1, pf, base_sha=BASE0), _StubAgent([_ok()]), al, "t-appr")
            ag_s, gh_c, ag_c = _StubAgent([_ok()]), _StubGH(SHA2, pf, compare_files=delta, base_sha=BASE0), _StubAgent([_ok()])
            a_s, a_c = rdir(20, _StubGH(SHA1, pf, base_sha=BASE0), ag_s, al, "t-appr"), rdir(20, gh_c, ag_c, al, "t-appr")
            rdir(21, _StubGH(SHA1, pf, base_sha=BASE0), _StubAgent([_ok()]), dl, "t-drift")
            ag_dr = _StubAgent([_ok()])
            a_dr = rdir(21, _StubGH(SHA2, pf, compare_files=delta, base_sha=BASE1), ag_dr, dl, "t-drift")
            rdir(1, _StubGH(SHA1, pf), _StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing null guard", "evidence": "app.py:1"}])]), inc_l, "t-inc")
            ag_d2, ag_p2 = _StubAgent([_ok()]), _StubAgent([_ok()])
            rd2 = rdir(1, _StubGH(SHA2, pf, compare_files=[{"filename": "app.py", "patch": hunk}, {"filename": "y.py", "changes": 10}]), ag_d2, inc_l, "t-inc")
            review_pr(repo_slug="sovereignworks/sov-canary", pr_number=2, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing null guard", "evidence": "app.py:1"}])]), ledger_path=p_l)
            rp2 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=2, enrolled=ENROLLED, gh=_StubGH(SHA2, pf, compare_files=[]), agent=ag_p2, ledger_path=p_l)
            self.assertEqual((a1["approved"], a_s["reason"], len(ag_s.calls), a_c["approved"], gh_c.compare_calls, a_dr["reason"], len(ag_dr.calls), rd2["reason"], len(ag_d2.calls), rp2["reason"], len(ag_p2.calls)), (True, "already_approved_sha", 0, True, [(SHA1, SHA2)], "base_sha_drift", 0, "r2_delta_incomplete", 0, "r2_delta_unavailable", 0))
            for route, key, fname in (("direct", "t-leg", "leg_d.json"), ("pr", "sovereignworks/sov-canary:story:story-77", "leg_p.json")):
                ll, ml, ag_l, ag_m = Path(td) / fname, Path(td) / f"m_{fname}", _StubAgent([_ok()]), _StubAgent([_ok()])
                ll.write_text(json.dumps({key: {"status": "approved", "rounds_completed": 1, "approved_sha": SHA1, "base_sha": None}}), encoding="utf-8")
                ml.write_text(json.dumps({key: {"status": "approved", "rounds_completed": 1, "approved_sha": SHA1, "base_sha": BASE0}}), encoding="utf-8")
                fn = (lambda gh, ag, lp, k=key: rdir(22, gh, ag, lp, k)) if route == "direct" else (lambda gh, ag, lp: review_pr(repo_slug="sovereignworks/sov-canary", pr_number=22, enrolled=ENROLLED, gh=gh, agent=ag, ledger_path=lp))
                rl, rm = fn(_StubGH(SHA2, pf, compare_files=delta, base_sha=BASE0), ag_l, ll), fn(_StubGH(SHA2, pf, compare_files=delta, base_sha=""), ag_m, ml)
                self.assertEqual((rl["reason"], len(ag_l.calls), rm["reason"], len(ag_m.calls)), ("base_sha_missing_requires_reconciliation", 0, "base_sha_missing_requires_reconciliation", 0))

    def test_severity_conflicts_ancestry_default_ledger_high_blocks_line_scope_and_dispute(self) -> None:
        self.assertEqual((review_mod._classify_dict_severity({"severity": "critical", "blocking": False}), review_mod._classify_dict_severity({"severity": "medium", "blocking": True})), (("critical", False, True), ("medium", False, True)))
        p_nb = parse_verdict_json(json.dumps({"verdict": "CHANGES_REQUESTED", "summary": "Minor", "findings": [{"severity": "medium", "issue": "Refactor helper", "evidence": "app.py:4"}, {"severity": "nit", "issue": "Spacing", "evidence": "app.py:6"}]}))
        self.assertEqual((p_nb["grounded_findings"], p_nb["evidence_valid"], len(p_nb["medium_followups"]), len(p_nb["nits"])), ([], False, 1, 1))
        pf = [{"filename": "app.py", "status": "modified", "patch": "@@ -10,2 +10,3 @@\n+x = 1\n"}]
        class _DivGH(_StubGH):
            def compare_commits_meta(self, _o: str, _r: str, _b: str, _h: str) -> dict:
                return {"status": "diverged", "merge_base_sha": BASE0, "files": pf}
        with tempfile.TemporaryDirectory() as td:
            nm, rdir = Path(td) / "no-m", lambda pr, gh, ag, lp, tk, **kw: review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=pr, enrolled=ENROLLED, gh=gh, agent=ag, author_family="google", ledger_path=lp, mirror_root=Path(td) / "no-m", task_key=tk, **kw)
            # Conflicting critical blocking=false + synthetic_prototype cap=1.
            rc = rdir(7, _StubGH(SHA1, pf), _StubAgent([_ok("Bad", findings=[{"severity": "critical", "blocking": False, "issue": "Auth bypass bug", "evidence": "app.py:10"}])]), Path(td) / "c.json", "t-conf")
            s1 = rdir(9, _StubGH(SHA1, pf), _StubAgent([_rej("R1", [{"severity": "high", "issue": "Prototype defect", "evidence": "app.py:10"}])]), Path(td) / "syn.json", "t-syn", review_profile="synthetic_prototype")
            self.assertEqual((rc["approved"], rc["reason"], len(rc["conflicting_findings"]), s1["max_rounds"], s1["reason"]), (False, "conflicting_severity_adjudication", 1, 1, "synthetic_prototype_round_cap_reached"))
            # 1. No PID fallback: ledger_path=None without durable path holds fail-closed (0 calls); SOV_QA_REVIEW_LEDGER persists across calls.
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SOV_QA_REVIEW_LEDGER", None)
                with mock.patch("sov_qa.review.DEFAULT_REVIEW_LEDGER_PATH", str(Path(td) / "missing_dir" / "ledger.json")):
                    ag_hold = _StubAgent([_ok()])
                    r_hold = rdir(41, _StubGH(SHA1, pf), ag_hold, None, "t-none-hold")
                    self.assertEqual((r_hold["reason"], r_hold["stop_automatic_calls"], len(ag_hold.calls), review_mod._resolve_ledger_path(None)), ("review_ledger_unavailable", True, 0, None))
            env_ledger = str(Path(td) / "durable_env.json")
            with mock.patch.dict(os.environ, {"SOV_QA_REVIEW_LEDGER": env_ledger}, clear=False):
                ag_n = _StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing null guard", "evidence": "app.py:10"}]), _rej("R2", [{"severity": "high", "issue": "Unhandled edge case", "evidence": "app.py:10"}]), _ok()])
                rdir(41, _StubGH(SHA1, pf), ag_n, None, "t-none-cap")
                rdir(41, _StubGH(SHA2, pf, compare_files=pf), ag_n, None, "t-none-cap")
                r3_n = rdir(41, _StubGH(SHA3, pf, compare_files=pf), ag_n, None, "t-none-cap")
                self.assertEqual((r3_n["reason"], r3_n["stop_automatic_calls"], len(ag_n.calls)), ("awaiting_architect_decision", True, 2))
            # 1b. Alternating story/PR/explicit-task aliases across review_pr and review_direct_pr never permit a 3rd review.
            al_l = Path(td) / "alias.json"
            ag_al = _StubAgent([_rej("R1", [{"severity": "high", "issue": "Bug 1", "evidence": "app.py:10"}]), _rej("R2", [{"severity": "high", "issue": "Bug 2", "evidence": "app.py:10"}]), _ok()])
            review_pr(repo_slug="sovereignworks/sov-canary", pr_number=51, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=ag_al, ledger_path=al_l, task_key="story-alias-51")
            review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=51, enrolled=ENROLLED, gh=_StubGH(SHA2, pf, compare_files=pf), agent=ag_al, author_family="google", ledger_path=al_l, mirror_root=nm)
            r_al3 = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=51, enrolled=ENROLLED, gh=_StubGH(SHA3, pf, compare_files=pf), agent=ag_al, ledger_path=al_l, task_key="story-alias-51")
            r_al4 = rdir(51, _StubGH(SHA3, pf, compare_files=pf), ag_al, al_l, "other-explicit-51")
            self.assertEqual((r_al3["reason"], r_al4["reason"], len(ag_al.calls)), ("awaiting_architect_decision", "awaiting_architect_decision", 2))
            # 1c. Partial patches rejected via metadata counts; pure/mixed renames preserve old/new names or hold incomplete.
            _, _, e_part = review_mod._load_strict_r2_delta(_StubGH(SHA2, [], compare_files=[{"filename": "a.py", "status": "modified", "changes": 8, "patch": "@@ -1,4 +1,4 @@\n-old\n+new"}]), "sovereignworks", "sov-canary", SHA1, SHA2)
            _, d_ren, e_ren = review_mod._load_strict_r2_delta(_StubGH(SHA2, [], compare_files=[{"filename": "new.py", "previous_filename": "old.py", "status": "renamed", "changes": 0, "patch": ""}]), "sovereignworks", "sov-canary", SHA1, SHA2)
            _, d_mix, e_mix = review_mod._load_strict_r2_delta(_StubGH(SHA2, [], compare_files=[{"filename": "new.py", "previous_filename": "old.py", "status": "renamed", "changes": 1, "additions": 1, "deletions": 0, "patch": "@@ -1 +1,2 @@\n+x = 1\n"}]), "sovereignworks", "sov-canary", SHA1, SHA2)
            _, _, e_no_prev = review_mod._load_strict_r2_delta(_StubGH(SHA2, [], compare_files=[{"filename": "new.py", "status": "renamed", "changes": 0, "patch": ""}]), "sovereignworks", "sov-canary", SHA1, SHA2)
            self.assertEqual((e_part, e_ren, "renamed from old.py" in d_ren and "new.py" in d_ren, e_mix, "renamed from old.py" in d_mix, e_no_prev), ("r2_delta_incomplete", "", True, "", True, "r2_delta_incomplete"))
            # 2. Divergent R2 compare (prior_sha not ancestor) fails closed with 0 calls.
            ld, ag_d = Path(td) / "div.json", _StubAgent([_ok()])
            rdir(42, _StubGH(SHA1, pf), _StubAgent([_rej("R1", [{"severity": "high", "issue": "Missing guard bug", "evidence": "app.py:10"}])]), ld, "t-div")
            rd = rdir(42, _DivGH(SHA2, pf), ag_d, ld, "t-div")
            self.assertEqual((rd["reason"], rd["escalate_to_architect"], len(ag_d.calls)), ("r2_prior_sha_not_ancestor", True, 0))
            # 3. APPROVE with grounded high finding blocks approval on direct & author paths.
            hf = [{"severity": "high", "issue": "Calculation fails", "evidence": "app.py:10"}]
            self.assertEqual((rdir(43, _StubGH(SHA1, pf), _StubAgent([_ok("OK", findings=hf)]), Path(td) / "hd.json", "t-hd")["approved"], review_pr(repo_slug="sovereignworks/sov-canary", pr_number=43, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=_StubAgent([_ok("OK", findings=hf)]), ledger_path=Path(td) / "hp.json", task_key="t-hp")["approved"]), (False, False))
            # 4. Line-scoped R2 separates untouched app.py:900 from R1/delta app.py:10.
            ls = Path(td) / "ls.json"
            rdir(44, _StubGH(SHA1, pf), _StubAgent([_rej("R1", [{"severity": "high", "issue": "Initial defect", "evidence": "app.py:10"}])]), ls, "t-ls")
            ro_h = rdir(44, _StubGH(SHA2, pf, compare_files=pf), _StubAgent([_rej("OOS", [{"severity": "high", "issue": "Unrelated line bug", "evidence": "app.py:900"}])]), ls, "t-ls")
            ro_c = rdir(44, _StubGH(SHA2, pf, compare_files=pf), _StubAgent([_rej("Crit", [{"severity": "critical", "issue": "Unrelated crash", "evidence": "app.py:900"}])]), ls, "t-ls")
            self.assertEqual((ro_h["reason"], ro_c["reason"], len(ro_c["out_of_scope_critical_findings"])), ("out_of_scope_rereview_findings", "out_of_scope_critical_failure", 1))
            # 5. Repeated dispute + stale_head_evidence assertions.
            lr, df = Path(td) / "rep.json", [{"severity": "high", "issue": "Missing guard on input", "evidence": "app.py:10"}]
            rdir(45, _StubGH(SHA1, pf), _StubAgent([_rej("R1", df)]), lr, "t-rep")
            rr = rdir(45, _StubGH(SHA2, pf, compare_files=pf), _StubAgent([_rej("R2", df)]), lr, "t-rep")
            rs = rdir(46, _StubGH(SHA1, pf), _StubAgent([]), Path(td) / "st.json", "t-st", expected_head_sha=SHA2)
            self.assertEqual((rr["reason"], rr["stop_automatic_calls"], rs["reason"], rs["stop_automatic_calls"], nm.exists()), ("repeated_dispute", True, "stale_head_evidence", True, False))

    def test_durable_reservation_crash_reconciliation_concurrency_and_entrypoints(self) -> None:
        pf = [{"filename": "app.py", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}]
        with tempfile.TemporaryDirectory() as td:
            nm, d_cr, p_cr = Path(td) / "no-m", Path(td) / "d_crash.json", Path(td) / "p_crash.json"
            def _boom(ledger_file: Path, key: str):
                def _inner(_p: dict) -> None:
                    self.assertEqual(json.loads(ledger_file.read_text(encoding="utf-8"))[key]["status"], "in_progress")
                    raise RuntimeError("simulated_crash_after_dispatch")
                return _inner
            with self.assertRaises(RuntimeError):
                review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=31, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=_StubAgent([], on_call=_boom(d_cr, "t-dcrash")), author_family="google", ledger_path=d_cr, mirror_root=nm, task_key="t-dcrash")
            ag_dr, ag_pr = _StubAgent([_ok()]), _StubAgent([_ok()])
            rec_d = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=31, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=ag_dr, author_family="google", ledger_path=d_cr, mirror_root=nm, task_key="t-dcrash")
            with self.assertRaises(RuntimeError):
                review_pr(repo_slug="sovereignworks/sov-canary", pr_number=32, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=_StubAgent([], on_call=_boom(p_cr, "sovereignworks/sov-canary:story:story-77")), ledger_path=p_cr)
            rec_p = review_pr(repo_slug="sovereignworks/sov-canary", pr_number=32, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=ag_pr, ledger_path=p_cr)
            self.assertEqual((rec_d["reason"], len(ag_dr.calls), rec_p["reason"], len(ag_pr.calls)), ("interrupted_review_requires_reconciliation", 0, "interrupted_review_requires_reconciliation", 0))
            conc_l, entered, release, res1, ag2 = Path(td) / "conc.json", threading.Event(), threading.Event(), {}, _StubAgent([_ok()])
            t1 = threading.Thread(target=lambda: res1.update(review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=_StubAgent([_ok()], entered=entered, release=release), author_family="google", ledger_path=conc_l, mirror_root=nm, task_key="t-lock")))
            t1.start()
            self.assertTrue(entered.wait(timeout=3))
            try:
                dup = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=6, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=ag2, author_family="google", ledger_path=conc_l, mirror_root=nm, task_key="t-lock")
                self.assertEqual((dup["reason"], len(ag2.calls)), ("duplicate_concurrent_review", 0))
            finally:
                release.set()
                t1.join(timeout=5)
            # Atomic compare-and-reserve blocks concurrent R2 across story/PR aliases (barrier in compare_commits) AND preserves nominal APPROVE blocking feedback!
            race_l = Path(td) / "alias_race.json"
            review_pr(repo_slug="sovereignworks/sov-canary", pr_number=10, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=_StubAgent([_rej("R1", [{"severity": "high", "issue": "Bug", "evidence": "app.py:10"}])]), ledger_path=race_l)
            bar, race_out = threading.Barrier(2, timeout=0.5), []
            class _BarGH(_StubGH):
                def compare_commits_meta(self, o: str, r: str, b: str, h: str) -> dict:
                    try:
                        bar.wait()
                    except threading.BrokenBarrierError:
                        pass
                    return {"status": "ahead", "merge_base_sha": b, "files": self.compare_commits(o, r, b, h)}
            gh_b1, gh_b2, ag_b1, ag_b2 = _BarGH(SHA2, pf, compare_files=pf), _BarGH(SHA2, pf, compare_files=pf), _StubAgent([_ok()]), _StubAgent([_ok()])
            rt1 = threading.Thread(target=lambda: race_out.append(review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=10, enrolled=ENROLLED, gh=gh_b1, agent=ag_b1, author_family="google", ledger_path=race_l, mirror_root=nm)))
            rt2 = threading.Thread(target=lambda: race_out.append(review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=10, enrolled=ENROLLED, gh=gh_b2, agent=ag_b2, author_family="google", ledger_path=race_l, mirror_root=nm, task_key="sovereignworks/sov-canary:story:story-77")))
            rt1.start()
            rt2.start()
            rt1.join(timeout=5)
            rt2.join(timeout=5)
            self.assertEqual((sum(1 for r in race_out if r.get("approved")), len(ag_b1.calls) + len(ag_b2.calls), len(gh_b1.check_runs) + len(gh_b2.check_runs)), (1, 1, 1))
            fb_blk = loop_mod._review_feedback({"approved": False, "reason": "changes_requested", "seats": [{"verdict": "APPROVE", "summary": "High issue", "grounded_findings": ["Null deref [evidence: app.py:1]"], "findings": ["Null deref [evidence: app.py:1]"]}]})
            fb_ok = loop_mod._review_feedback({"approved": True, "reason": "changes_requested", "seats": [{"verdict": "APPROVE", "summary": "Clean", "grounded_findings": [], "findings": []}]})
            self.assertTrue("Null deref" in fb_blk and "app.py:1" in fb_blk and fb_ok == "changes_requested")
            tok, enr = Path(td) / "t.txt", Path(td) / "e.json"
            tok.write_text("tok\n", encoding="utf-8")
            tok.chmod(0o600)
            enr.write_text(json.dumps(ENROLLED), encoding="utf-8")
            with mock.patch.object(direct_mod, "review_direct_pr", return_value={"approved": True}) as m_dir, mock.patch.object(review_mod, "review_pr", return_value={"approved": True}) as m_rev, mock.patch.object(loop_mod, "review_pr", return_value={"approved": True, "seats": []}) as m_lp:
                self.assertEqual((direct_mod.main(["--repo", "sovereignworks/sov-canary", "--pr", "1", "--author-family", "google", "--enrolled-repos", str(enr), "--github-token-file", str(tok), "--agent-token-file", str(tok), "--ledger-file", str(conc_l), "--task-key", "tk-1", "--expected-head-sha", SHA1, "--review-profile", "synthetic_prototype"]), review_mod.main(["--repo", "sovereignworks/sov-canary", "--pr", "1", "--enrolled-repos", str(enr), "--github-token-file", str(tok), "--agent-token-file", str(tok), "--ledger-file", str(conc_l), "--task-key", "tk-2", "--expected-head-sha", SHA2])), (0, 0))
                loop_mod._timed_review_pr({"phase_timings_s": {"review": 0.0}, "model_calls": {"review": 0}}, repo_slug="sovereignworks/sov-canary", pr_number=1, enrolled=ENROLLED, gh=_StubGH(SHA1, pf), agent=_StubAgent([]), agile=None, review_id=None, reviewer_id="r", ledger_path=conc_l, task_key="tk-3", expected_head_sha=SHA3, review_profile="standard")
                self.assertEqual(((m_dir.call_args.kwargs["task_key"], m_dir.call_args.kwargs["expected_head_sha"], m_dir.call_args.kwargs["ledger_path"]), (m_rev.call_args.kwargs["task_key"], m_rev.call_args.kwargs["expected_head_sha"], m_rev.call_args.kwargs["ledger_path"]), (m_lp.call_args.kwargs["task_key"], m_lp.call_args.kwargs["expected_head_sha"], m_lp.call_args.kwargs["ledger_path"])), (("tk-1", SHA1, str(conc_l)), ("tk-2", SHA2, str(conc_l)), ("tk-3", SHA3, conc_l)))
                direct_mod.main(["--repo", "sovereignworks/sov-canary", "--pr", "1", "--author-family", "google", "--enrolled-repos", str(enr), "--github-token-file", str(tok), "--agent-token-file", str(tok)])
                review_mod.main(["--repo", "sovereignworks/sov-canary", "--pr", "1", "--enrolled-repos", str(enr), "--github-token-file", str(tok), "--agent-token-file", str(tok)])
                self.assertEqual((m_dir.call_args.kwargs["ledger_path"], m_rev.call_args.kwargs["ledger_path"]), (review_mod.DEFAULT_REVIEW_LEDGER_PATH, review_mod.DEFAULT_REVIEW_LEDGER_PATH))
