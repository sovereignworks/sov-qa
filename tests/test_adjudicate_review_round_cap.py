"""Tests for narrow review_round_cap_reached post-R2-approval test-only adjudication."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from sov_qa.adjudication import (
    ADJUDICATION_RECIPIENT,
    GITHUB_ACTIONS_APP_ID,
    RECEIPT_SCHEMA,
    SOVWORKS_REVIEWER_APP_ID,
    adjudicate_pr_round_cap,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "t@example.com",
            "HOME": str(cwd),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
        },
    )
    return proc.stdout.strip()


def _diff_sha(cwd: Path, parent: str, head: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), "diff", "--binary", "--no-renames", f"{parent}..{head}"],
        check=True,
        capture_output=True,
    )
    return hashlib.sha256(proc.stdout).hexdigest()


class _FakeAgile:
    def __init__(self, handoffs: list[dict]) -> None:
        self._handoffs = handoffs

    def rpc(self, _method: str, **_kw: object) -> list[dict]:
        return list(self._handoffs)


class _FakeGH:
    def __init__(self, checks_by_sha: dict[str, list[dict]], pr: dict, files: list[dict]) -> None:
        self.checks_by_sha = checks_by_sha
        self.pr = pr
        self.files = files
        self.created: list[dict] = []

    def get_pr(self, _o: str, _r: str, _n: int) -> dict:
        return self.pr

    def list_check_runs(self, _o: str, _r: str, sha: str) -> list[dict]:
        return list(self.checks_by_sha.get(sha, []))

    def list_pr_files(self, _o: str, _r: str, _n: int) -> list[dict]:
        return list(self.files)

    def list_pr_file_patches(self, _o: str, _r: str, _n: int) -> list[dict]:
        return list(self.files)

    def create_check_run(self, _o: str, _r: str, **kw: object) -> dict:
        self.created.append(dict(kw))
        return {"id": 5005}


class ReviewRoundCapAdjudicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.work = self.root / "work"
        self.mirror = self.root / "sov-qa.git"
        self.work.mkdir()
        _git(self.work, "init", "-b", "main")
        (self.work / "sov_qa").mkdir()
        (self.work / "tests").mkdir()
        (self.work / "sov_qa" / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
        (self.work / "tests" / "test_mod.py").write_text("a = 1\nb = 2\n", encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "base")
        self.base_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "-b", "feat/x")
        (self.work / "sov_qa" / "mod.py").write_text("VALUE = 2\n", encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "approved")
        self.approved_sha = _git(self.work, "rev-parse", "HEAD")
        (self.work / "tests" / "test_mod.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "fmt-child")
        self.head_sha = _git(self.work, "rev-parse", "HEAD")
        self.tree_sha = _git(self.work, "rev-parse", "HEAD^{tree}")
        self.diff_sha = _diff_sha(self.work, self.approved_sha, self.head_sha)
        subprocess.run(["git", "clone", "--bare", str(self.work), str(self.mirror)], check=True, capture_output=True)
        self.enrolled = {"repos": ["sovereignworks/sov-qa"]}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _checks(self, *, orig_ok: bool = True) -> dict[str, list[dict]]:
        orig = (
            [{"id": 1001, "name": "sov-qa/review", "status": "completed", "conclusion": "success", "app_id": SOVWORKS_REVIEWER_APP_ID, "output_summary": "approved"}]
            if orig_ok
            else []
        )
        head = [
            {"id": 2001, "name": "gate-guard", "status": "completed", "conclusion": "success", "app_id": GITHUB_ACTIONS_APP_ID, "output_summary": ""},
            {"id": 2002, "name": "test", "status": "completed", "conclusion": "success", "app_id": GITHUB_ACTIONS_APP_ID, "output_summary": ""},
        ]
        return {self.approved_sha: orig, self.head_sha: head}

    def _pr(self, *, head_sha: str | None = None, base_ref: str = "main") -> dict:
        return {
            "number": 143,
            "state": "open",
            "draft": False,
            "labels": [],
            "user": {"login": "neon"},
            "head": {"sha": head_sha or self.head_sha, "repo": {"full_name": "sovereignworks/sov-qa"}},
            "base": {"sha": self.base_sha, "ref": base_ref, "repo": {"full_name": "sovereignworks/sov-qa"}},
        }

    def _ledger(self, name: str = "ledger.json", *, head_sha: str | None = None, approved_sha: str | None = None, base_ref: str = "main", rejected: list[str] | None = None, reason: str = "review_round_cap_reached", findings: list[str] | None = None) -> Path:
        h = head_sha or self.head_sha
        a = approved_sha or self.approved_sha
        entry = {
            "task_key": "sovereignworks/sov-qa#143",
            "pr_key": "sovereignworks/sov-qa#143",
            "status": "awaiting_architect_decision",
            "approved_sha": a,
            "last_reviewed_sha": a,
            "base_sha": self.base_sha,
            "base_ref": base_ref,
            "rounds_completed": 2,
            "max_rounds": 2,
            "policy_paths": ["sov_qa/mod.py", "tests/test_mod.py"],
            "dissent_history": [{"round": 2, "head_sha": a, "approved": True, "findings": list(findings or [])}],
            "rejected_shas": list(rejected or []),
            "architect_decision": {
                "next_owner": "architect",
                "reason": reason,
                "head_sha": h,
                "prior_sha": a,
                "findings": list(findings or []),
                "stop_automatic_calls": True,
            },
        }
        lp = self.root / name
        lp.write_text(json.dumps({"sovereignworks/sov-qa#143": entry}), encoding="utf-8")
        return lp

    def _pair(self, *, head_sha: str | None = None, tree_sha: str | None = None, diff_sha: str | None = None, base_ref: str = "main", fps: list[str] | None = None) -> tuple[dict, _FakeAgile]:
        h = head_sha or self.head_sha
        t = tree_sha or self.tree_sha
        d = diff_sha if diff_sha is not None else self.diff_sha
        f_list = [] if fps is None else fps
        ev = {"passed": 188, "failed": 0, "command": "python3 -W error -m unittest discover -s tests", "head_sha": h}
        receipt = {
            "schema": RECEIPT_SCHEMA,
            "verdict": "APPROVE",
            "repo": "sovereignworks/sov-qa",
            "pr_number": 143,
            "task_key": "sovereignworks/sov-qa#143",
            "head_sha": h,
            "tree_sha": t,
            "base_sha": self.base_sha,
            "parent_sha": self.approved_sha,
            "expected_prior_round_sha": self.approved_sha,
            "no_new_findings": True,
            "resolved_fingerprints": f_list,
            "diff_sha256": d,
            "base_ref": base_ref,
            "test_evidence": ev,
        }
        handoff = {
            "id": "handoff-cap-1",
            "sender_id": "sovworks_architect",
            "recipient": ADJUDICATION_RECIPIENT,
            "ref_id": "adjudication:sovereignworks/sov-qa#143",
            "body": json.dumps(receipt, separators=(",", ":")),
        }
        disp = {
            "schema_version": 1,
            "verdict": "APPROVE",
            "adjudicator": "sovworks_architect",
            "handoff_id": "handoff-cap-1",
            "no_new_findings": True,
            "repo": "sovereignworks/sov-qa",
            "pr_number": 143,
            "task_key": "sovereignworks/sov-qa#143",
            "head_sha": h,
            "tree_sha": t,
            "base_sha": self.base_sha,
            "parent_sha": self.approved_sha,
            "expected_prior_round_sha": self.approved_sha,
            "resolved_findings": f_list,
            "diff_sha256": d,
            "base_ref": base_ref,
            "test_evidence": ev,
            "ci_required_checks": ["gate-guard", "test"],
        }
        return disp, _FakeAgile([handoff])

    def test_accepts_zero_finding_test_child_and_replays_idempotently(self) -> None:
        lp = self._ledger()
        disp, agile = self._pair()
        gh = _FakeGH(self._checks(), self._pr(), [{"filename": "tests/test_mod.py", "status": "modified"}])
        res = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp,
            enrolled=self.enrolled, gh=gh, agile=agile, ledger_path=lp, mirror_root=self.root,
            trusted_origin_author="neon",
        )
        self.assertEqual((res["ok"], res["approved"], res["model_calls"], res["resolved_findings_count"]), (True, True, 0, 0))
        saved = json.loads(lp.read_text())["sovereignworks/sov-qa#143"]
        self.assertEqual(len(saved["dissent_history"]), 1)
        self.assertEqual(saved["adjudication_history"][0]["diff_sha256"], self.diff_sha)
        replay = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp,
            enrolled=self.enrolled, gh=gh, agile=agile, ledger_path=lp, mirror_root=self.root,
            trusted_origin_author="neon",
        )
        self.assertEqual((replay["ok"], replay["idempotent_retry"], len(gh.created)), (True, True, 1))

    def test_refuses_bad_diff_sha_missing_orig_check_retarget_and_rejected(self) -> None:
        lp = self._ledger()
        files = [{"filename": "tests/test_mod.py", "status": "modified"}]
        bad_d, agile_d = self._pair(diff_sha="0" * 64)
        res_d = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=bad_d,
            enrolled=self.enrolled, gh=_FakeGH(self._checks(), self._pr(), files), agile=agile_d, ledger_path=lp, mirror_root=self.root,
            trusted_origin_author="neon",
        )
        self.assertEqual((res_d["ok"], res_d["reason"]), (False, "diff_sha256_mismatch"))

        disp, agile = self._pair()
        res_chk = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self._checks(orig_ok=False), self._pr(), files), agile=agile, ledger_path=lp, mirror_root=self.root,
            trusted_origin_author="neon",
        )
        self.assertEqual((res_chk["ok"], res_chk["reason"]), (False, "prior_review_check_missing"))

        res_ref = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self._checks(), self._pr(base_ref="release"), files), agile=agile, ledger_path=lp, mirror_root=self.root,
            trusted_origin_author="neon",
        )
        self.assertEqual((res_ref["ok"], res_ref["reason"]), (False, "base_ref_changed"))

        lp_rej = self._ledger("rej.json", rejected=[self.head_sha])
        res_rej = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp,
            enrolled=self.enrolled, gh=_FakeGH(self._checks(), self._pr(), files), agile=agile, ledger_path=lp_rej, mirror_root=self.root,
            trusted_origin_author="neon",
        )
        self.assertEqual((res_rej["ok"], res_rej["reason"]), (False, "rework_shopping_blocked"))

    def test_refuses_non_test_mode_change_rename_and_empty_fps_on_r2_hold(self) -> None:
        # Mode change 100644 -> 100755 must fail.
        _git(self.work, "checkout", "-B", "feat/mode", self.approved_sha)
        (self.work / "tests" / "test_mod.py").chmod(0o755)
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "chmod")
        mode_sha = _git(self.work, "rev-parse", "HEAD")
        mode_tree = _git(self.work, "rev-parse", "HEAD^{tree}")
        mode_diff = _diff_sha(self.work, self.approved_sha, mode_sha)
        m2 = self.root / "m_mode" / "sov-qa.git"
        m2.parent.mkdir()
        subprocess.run(["git", "clone", "--bare", str(self.work), str(m2)], check=True, capture_output=True)
        lp_m = self._ledger("mode.json", head_sha=mode_sha)
        disp_m, agile_m = self._pair(head_sha=mode_sha, tree_sha=mode_tree, diff_sha=mode_diff)
        res_m = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp_m,
            enrolled=self.enrolled,
            gh=_FakeGH({self.approved_sha: self._checks()[self.approved_sha], mode_sha: self._checks()[self.head_sha]}, self._pr(head_sha=mode_sha), [{"filename": "tests/test_mod.py", "status": "modified"}]),
            agile=agile_m, ledger_path=lp_m, mirror_root=m2.parent, trusted_origin_author="neon",
        )
        self.assertEqual((res_m["ok"], res_m["reason"]), (False, "post_r2_cap_non_modify_forbidden"))

        # Existing round_2_needs_more_work hold must still refuse empty fingerprints.
        lp_r2 = self._ledger("r2.json", reason="round_2_needs_more_work", findings=[])
        disp_r2, agile_r2 = self._pair()
        res_r2 = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp_r2,
            enrolled=self.enrolled, gh=_FakeGH(self._checks(), self._pr(), [{"filename": "tests/test_mod.py", "status": "modified"}]), agile=agile_r2, ledger_path=lp_r2, mirror_root=self.root,
            trusted_origin_author="neon",
        )
        self.assertEqual((res_r2["ok"], res_r2["reason"]), (False, "prior_findings_absent"))

    def test_refuses_rename_and_two_commit_chain(self) -> None:
        _git(self.work, "checkout", "-B", "feat/ren", self.approved_sha)
        _git(self.work, "mv", "tests/test_mod.py", "tests/test_renamed.py")
        _git(self.work, "commit", "-m", "rename")
        ren_sha = _git(self.work, "rev-parse", "HEAD")
        ren_tree = _git(self.work, "rev-parse", "HEAD^{tree}")
        ren_diff = _diff_sha(self.work, self.approved_sha, ren_sha)
        mr = self.root / "m_ren" / "sov-qa.git"
        mr.parent.mkdir()
        subprocess.run(["git", "clone", "--bare", str(self.work), str(mr)], check=True, capture_output=True)
        lp_r = self._ledger("ren.json", head_sha=ren_sha)
        disp_r, agile_r = self._pair(head_sha=ren_sha, tree_sha=ren_tree, diff_sha=ren_diff)
        res_r = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp_r,
            enrolled=self.enrolled,
            gh=_FakeGH({self.approved_sha: self._checks()[self.approved_sha], ren_sha: self._checks()[self.head_sha]}, self._pr(head_sha=ren_sha), [{"filename": "tests/test_renamed.py", "status": "renamed"}]),
            agile=agile_r, ledger_path=lp_r, mirror_root=mr.parent, trusted_origin_author="neon",
        )
        self.assertEqual((res_r["ok"], res_r["reason"]), (False, "post_r2_cap_non_modify_forbidden"))

        _git(self.work, "checkout", "-B", "feat/two", self.head_sha)
        (self.work / "tests" / "test_mod.py").write_text("a = 1\nb = 2\nc = 4\n", encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "second")
        two_sha = _git(self.work, "rev-parse", "HEAD")
        two_tree = _git(self.work, "rev-parse", "HEAD^{tree}")
        two_diff = _diff_sha(self.work, self.approved_sha, two_sha)
        mt = self.root / "m_two" / "sov-qa.git"
        mt.parent.mkdir()
        subprocess.run(["git", "clone", "--bare", str(self.work), str(mt)], check=True, capture_output=True)
        lp_t = self._ledger("two.json", head_sha=two_sha)
        disp_t, agile_t = self._pair(head_sha=two_sha, tree_sha=two_tree, diff_sha=two_diff)
        res_t = adjudicate_pr_round_cap(
            repo_slug="sovereignworks/sov-qa", pr_number=143, disposition=disp_t,
            enrolled=self.enrolled,
            gh=_FakeGH({self.approved_sha: self._checks()[self.approved_sha], two_sha: self._checks()[self.head_sha]}, self._pr(head_sha=two_sha), [{"filename": "tests/test_mod.py", "status": "modified"}]),
            agile=agile_t, ledger_path=lp_t, mirror_root=mt.parent, trusted_origin_author="neon",
        )
        self.assertEqual((res_t["ok"], res_t["reason"]), (False, "parent_sha_mismatch"))


if __name__ == "__main__":
    unittest.main()
