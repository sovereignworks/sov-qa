"""Offline real-git and HTTP-stub tests for deterministic base-only review revalidation."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sov_qa.base_revalidation import SOVWORKS_REVIEWER_APP_ID, read_git_diff_entries
from sov_qa.http_util import AgentClient, GitHubClient
from sov_qa.review_direct import load_direct_review_repos, review_direct_pr
from tests._fixtures import JsonHandler, serve_http

REPO = "sovereignworks/sov-qa"
SHORT = "sov-qa"
TASK_112 = "sov-qa:pr112:durable-batch-runner"
PR_112 = f"{REPO}#112"


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True, env=_git_env())
    return proc.stdout.strip()


def _commit(work: Path, files: dict[str, tuple[str, int]], msg: str) -> str:
    for rel, (content, mode) in files.items():
        path = work / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)
    _git(work, "add", "-A")
    _git(work, "commit", "-m", msg)
    return _git(work, "rev-parse", "HEAD")


def _build_base_repo(td: Path) -> tuple[Path, Path, dict[str, str]]:
    work = td / "work"
    mirror_root = td / "mirrors"
    mirror = mirror_root / f"{SHORT}.git"
    work.mkdir()
    mirror_root.mkdir()
    _git(work, "init", "-b", "main")
    shas: dict[str, str] = {}
    shas["old_base"] = _commit(work, {"README.md": ("base\n", 0o644), "core.py": ("x = 1\n", 0o644)}, "base")
    _git(work, "checkout", "-b", "feat/pr112")
    shas["r1_head"] = _commit(work, {"tools/runner.py": ("def run(): return 0\n", 0o644)}, "pr112 r1")
    shas["approved"] = _commit(work, {"tools/runner.py": ("def run(): return 1\n", 0o644), "tests/test_r.py": ("ok = True\n", 0o644)}, "pr112 r2")
    _git(work, "checkout", "main")
    shas["new_base"] = _commit(work, {"docs/unrelated.md": ("note\n", 0o644)}, "advance main")
    _git(work, "checkout", "-b", "feat/pr112-sync", shas["approved"])
    _git(work, "merge", "--no-ff", "main", "-m", "sync main")
    shas["synced_head"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/pr112-conflict", shas["approved"])
    _git(work, "merge", "--no-ff", "--no-commit", "main")
    (work / "tools/runner.py").write_text("def run(): return 999\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "sync with conflict edit")
    shas["conflict_head"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/pr112-chmod", shas["approved"])
    _git(work, "merge", "--no-ff", "--no-commit", "main")
    (work / "tools/runner.py").chmod(0o755)
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "sync with chmod")
    shas["chmod_head"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/pr112-drop", shas["approved"])
    _git(work, "merge", "--no-ff", "--no-commit", "main")
    _git(work, "rm", "tests/test_r.py")
    _git(work, "commit", "-m", "sync with dropped file")
    shas["drop_head"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/pr112-extra", shas["approved"])
    _git(work, "merge", "--no-ff", "--no-commit", "main")
    (work / "sneaky.py").write_text("evil = 1\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "sync with extra file")
    shas["extra_head"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/main-overlap", shas["new_base"])
    shas["overlap_base"] = _commit(work, {"tools/runner.py": ("def run(): return 2\n", 0o644)}, "main adds same file")
    _git(work, "checkout", "-b", "feat/pr112-main2", shas["new_base"])
    shas["main2"] = _commit(work, {"docs/unrelated2.md": ("n2\n", 0o644)}, "later main")
    _git(work, "checkout", "-b", "feat/pr112-sync2", shas["synced_head"])
    _git(work, "merge", "--no-ff", shas["main2"], "-m", "sync main2")
    shas["synced_head2"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/pr112-rebased", shas["new_base"])
    shas["rebased_head"] = _commit(work, {"tools/runner.py": ("def run(): return 1\n", 0o644), "tests/test_r.py": ("ok = True\n", 0o644)}, "rebased")
    _git(work, "checkout", "-b", "feat/stack-child", shas["approved"])
    shas["child_approved"] = _commit(work, {"tools/child.py": ("child = 1\n", 0o644)}, "child")
    _git(work, "checkout", "-b", "feat/parent-merged", shas["new_base"])
    _git(work, "merge", "--no-ff", shas["approved"], "-m", "merge pr112")
    shas["parent_merged_main"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/child-sync", shas["child_approved"])
    _git(work, "merge", "--no-ff", shas["parent_merged_main"], "-m", "sync child to main")
    shas["child_synced"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/unintegrated-main", shas["new_base"])
    shas["squash_main"] = _commit(work, {"tools/runner.py": ("def run(): return 1\n", 0o644), "tests/test_r.py": ("ok = True\n", 0o644)}, "squash pr112")
    _git(work, "checkout", "-b", "feat/child-sync-squash", shas["child_approved"])
    _git(work, "merge", "--no-ff", shas["squash_main"], "-m", "sync child to squashed main")
    shas["child_synced_squash"] = _git(work, "rev-parse", "HEAD")
    _git(work, "checkout", "-b", "feat/mod-core", shas["old_base"])
    shas["mod_approved"] = _commit(work, {"core.py": ("x = 2\n", 0o644)}, "mod core")
    _git(work, "checkout", "-b", "feat/main-mod-core", shas["old_base"])
    shas["main_mod_base"] = _commit(work, {"core.py": ("x = 10\n", 0o644)}, "main mods core")
    _git(work, "checkout", "-b", "feat/mod-merged", shas["mod_approved"])
    merge_proc = subprocess.run(
        ["git", "-C", str(work), "merge", "--no-ff", "--no-commit", shas["main_mod_base"]],
        check=False, capture_output=True, text=True, env=_git_env(),
    )
    if merge_proc.returncode != 1:
        raise AssertionError(f"expected conflict merge rc=1, got {merge_proc.returncode}: {merge_proc.stderr}")
    (work / "core.py").write_text("x = 2\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "force keep PR content over changed base preimage")
    shas["preimage_mismatch_head"] = _git(work, "rev-parse", "HEAD")
    _git(work, "clone", "--bare", str(work), str(mirror))
    return work, mirror_root, shas


def _pr112_ledger_entry(shas: dict[str, str], *, status: str = "awaiting_architect_decision", reason: str = "review_round_cap_reached") -> dict[str, Any]:
    dissent = [
        {
            "round": 1, "head_sha": shas["r1_head"], "approved": False,
            "seats": [{"family": "anthropic", "call_id": "5e385638", "verdict": "CHANGES_REQUESTED", "summary": "Fix fallback"}],
            "findings": ["Fallback bug [evidence: tools/runner.py:1]"], "out_of_scope_critical_findings": [], "conflicting_findings": [],
        },
        {
            "round": 2, "head_sha": shas["approved"], "approved": True,
            "seats": [{"family": "anthropic", "call_id": "648c4d42", "verdict": "APPROVE", "summary": "All fixed"}],
            "findings": [], "out_of_scope_critical_findings": [], "conflicting_findings": [],
        },
    ]
    entry: dict[str, Any] = {
        "task_key": TASK_112, "pr_key": PR_112, "attempts": 2, "rounds_completed": 2, "max_rounds": 2,
        "last_reviewed_sha": shas["approved"], "base_sha": shas["old_base"], "approved_sha": shas["approved"],
        "dissent_history": dissent, "status": status, "alias_keys": [TASK_112, PR_112],
    }
    if status == "awaiting_architect_decision":
        entry["architect_decision"] = {
            "next_owner": "architect", "reason": reason, "task_key": TASK_112, "pr_key": PR_112,
            "head_sha": shas["rebased_head"], "prior_sha": shas["approved"], "round_number": 3, "max_rounds": 2,
            "findings": [], "dissent": dissent, "out_of_scope_critical_findings": [], "stop_automatic_calls": True,
        }
    return {TASK_112: entry, PR_112: dict(entry)}


def _trusted_check(call_id: str = "648c4d42", fam: str = "anthropic", author: str = "google", conclusion: str = "success", app_id: int = SOVWORKS_REVIEWER_APP_ID, cid: int = 101) -> dict[str, Any]:
    summary = f"Direct PR review (author family: `{author}`, round `2/2`, workspace: `bwrap-mirror`)\n- Seat 1 (`{fam}`, call `{call_id}`): **APPROVE** — All fixed"
    return {"id": cid, "name": "sov-qa/review", "status": "completed", "conclusion": conclusion, "app": {"id": app_id}, "completed_at": "2026-12-18T12:00:00Z", "output": {"summary": summary}}


class _StubGh:
    def __init__(self, *, pr: dict[str, Any], files: list[dict[str, Any]], checks: dict[str, list[dict[str, Any]]], pr_seq: list[dict[str, Any]] | None = None, fail_checks: bool = False):
        self.pr = pr
        self.pr_seq = list(pr_seq or [])
        self.files = files
        self.checks = {k: list(v) for k, v in checks.items()}
        self.fail_checks = fail_checks
        self.posted: list[dict[str, Any]] = []
        self.agent_calls: list[dict[str, Any]] = []
        self._next_id = 500
        parent = self

        class GhHandler(JsonHandler):
            def do_GET(self) -> None:
                if self.path.endswith("/pulls/112") or self.path.endswith("/pulls/114"):
                    self.send_json(200, parent.pr_seq.pop(0) if parent.pr_seq else parent.pr)
                elif "/pulls/" in self.path and "/files" in self.path:
                    self.send_json(200, parent.files)
                elif "/check-runs" in self.path:
                    if parent.fail_checks:
                        self.send_json(503, {"error": "down"})
                        return
                    sha = self.path.split("/commits/", 1)[1].split("/check-runs", 1)[0]
                    self.send_json(200, {"check_runs": parent.checks.get(sha, [])})
                else:
                    self.send_json(404, {"error": self.path})

            def do_POST(self) -> None:
                body = self.read_json()
                if self.path.endswith("/check-runs"):
                    parent._next_id += 1
                    rec = {"id": parent._next_id, "name": body["name"], "status": body["status"], "conclusion": body["conclusion"], "app": {"id": SOVWORKS_REVIEWER_APP_ID}, "completed_at": "2026-12-18T22:00:00Z", "output": body["output"]}
                    parent.posted.append(rec)
                    parent.checks.setdefault(body["head_sha"], []).append(rec)
                    self.send_json(201, rec)
                else:
                    self.send_json(404, {"error": self.path})

        class AgentHandler(JsonHandler):
            def do_POST(self) -> None:
                parent.agent_calls.append(self.read_json())
                self.send_json(500, {"error": "must_not_call_model"})

        self.gh_srv, self._gh_url = serve_http(GhHandler)
        self.ag_srv, self._ag_url = serve_http(AgentHandler)

    @property
    def gh(self) -> GitHubClient:
        return GitHubClient("gh-tok", api_base=self._gh_url)

    @property
    def agent(self) -> AgentClient:
        return AgentClient("ag-tok", base_url=self._ag_url)

    def close(self) -> None:
        self.gh_srv.shutdown()
        self.gh_srv.server_close()
        self.ag_srv.shutdown()
        self.ag_srv.server_close()


def _pr_doc(num: int, head_sha: str, base_sha: str, *, base_ref: str = "main", repo: str = REPO, labels: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {
        "number": num, "title": f"PR {num}", "body": "body", "state": "open", "draft": False,
        "user": {"login": "neon-dev"}, "labels": labels or [],
        "head": {"sha": head_sha, "ref": f"feat/pr{num}", "repo": {"full_name": repo}},
        "base": {"sha": base_sha, "ref": base_ref, "repo": {"full_name": REPO}},
    }


def _files_for(mirror: Path, base: str, head: str) -> list[dict[str, Any]]:
    entries = read_git_diff_entries(mirror, base, head) or []
    return [{"filename": e[5], "status": "added" if e[4] == "A" else "modified", "patch": "@@ -0,0 +1 @@\n+x"} for e in entries]


class TestBaseOnlyRevalidation(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.work, self.mirror_root, self.shas = _build_base_repo(self.td)
        cfg = self.td / "enrolled.json"
        cfg.write_text(json.dumps({"owner": "sovereignworks", "council_readonly_repos": [SHORT]}), encoding="utf-8")
        self.enrolled = load_direct_review_repos(cfg)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run(self, stub: _StubGh, ledger: Path, *, num: int = 112, task_key: str = TASK_112, author: str = "google", mirror_root: Path | None = None, expected_head: str | None = None) -> dict[str, Any]:
        return review_direct_pr(
            repo_slug=REPO, pr_number=num, enrolled=self.enrolled, gh=stub.gh, agent=stub.agent,
            author_family=author, ledger_path=ledger, mirror_root=self.mirror_root if mirror_root is None else mirror_root,
            task_key=task_key, expected_head_sha=expected_head,
        )

    def test_pr112_real_state_shape_revalidates_idempotently_and_chains(self) -> None:
        ledger = self.td / "l112.json"
        ledger.write_text(json.dumps(_pr112_ledger_entry(self.shas)), encoding="utf-8")
        files = _files_for(self.mirror_root / f"{SHORT}.git", self.shas["new_base"], self.shas["synced_head"])
        stub = _StubGh(pr=_pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), files=files, checks={self.shas["approved"]: [_trusted_check()]})
        try:
            res = self._run(stub, ledger)
            self.assertTrue(res["approved"])
            self.assertTrue(res["deterministic_revalidation"])
            self.assertEqual(res["model_calls"], 0)
            self.assertEqual(res["mode"], "base_only_update")
            self.assertFalse(res["idempotent_retry"])
            self.assertEqual(stub.agent_calls, [])
            self.assertEqual(len(stub.posted), 1)
            self.assertIn(self.shas["approved"], stub.posted[0]["output"]["summary"])
            saved = json.loads(ledger.read_text(encoding="utf-8"))[TASK_112]
            self.assertEqual(saved["approved_sha"], self.shas["approved"])
            self.assertEqual(saved["base_sha"], self.shas["old_base"])
            self.assertEqual(saved["rounds_completed"], 2)
            self.assertEqual(len(saved["dissent_history"]), 2)
            self.assertEqual(len(saved["archived_architect_decisions"]), 1)
            # Idempotent retry reuses exact check run without duplicating
            retry = self._run(stub, ledger)
            self.assertTrue(retry["approved"])
            self.assertTrue(retry["idempotent_retry"])
            self.assertEqual(retry["check_run_id"], res["check_run_id"])
            self.assertEqual(len(stub.posted), 1)
            # Second base refresh still binds back to ORIGINAL approved_sha/old_base
            stub.pr = _pr_doc(112, self.shas["synced_head2"], self.shas["main2"])
            res2 = self._run(stub, ledger)
            self.assertTrue(res2["approved"])
            self.assertEqual(res2["approved_sha"], self.shas["approved"])
            self.assertEqual(len(stub.posted), 2)
            self.assertEqual(stub.agent_calls, [])
        finally:
            stub.close()

    def test_stacked_parent_retarget_to_main_and_negative_retarget(self) -> None:
        task_114, pr_114 = "sov-qa:pr114:child", f"{REPO}#114"
        entry = {
            "task_key": task_114, "pr_key": pr_114, "attempts": 1, "rounds_completed": 1, "max_rounds": 2,
            "last_reviewed_sha": self.shas["child_approved"], "base_sha": self.shas["approved"], "base_ref": "feat/pr112",
            "approved_sha": self.shas["child_approved"], "author_family": "google", "status": "approved",
            "dissent_history": [{"round": 1, "head_sha": self.shas["child_approved"], "approved": True, "seats": [{"family": "anthropic", "call_id": "af656a4d", "verdict": "APPROVE", "summary": "ok"}], "findings": [], "out_of_scope_critical_findings": [], "conflicting_findings": []}],
        }
        ledger = self.td / "l114.json"
        ledger.write_text(json.dumps({task_114: entry, pr_114: entry}), encoding="utf-8")
        files = _files_for(self.mirror_root / f"{SHORT}.git", self.shas["parent_merged_main"], self.shas["child_synced"])
        checks = {self.shas["child_approved"]: [_trusted_check(call_id="af656a4d")]}
        stub = _StubGh(pr=_pr_doc(114, self.shas["child_synced"], self.shas["parent_merged_main"], base_ref="main"), files=files, checks=checks)
        try:
            res = self._run(stub, ledger, num=114, task_key=task_114)
            self.assertTrue(res["approved"])
            self.assertEqual(res["mode"], "stacked_parent_retarget")
            self.assertEqual(stub.agent_calls, [])
            # Unapproved non-main destination fails closed
            ledger_bad = self.td / "l114_bad.json"
            ledger_bad.write_text(json.dumps({task_114: entry, pr_114: entry}), encoding="utf-8")
            stub.pr = _pr_doc(114, self.shas["child_synced"], self.shas["parent_merged_main"], base_ref="evil-branch")
            bad = self._run(stub, ledger_bad, num=114, task_key=task_114)
            self.assertEqual(bad["reason"], "retarget_destination_not_approved")
            # Unintegrated (squashed) parent fails closed even after merging squashed main into child
            ledger_sq = self.td / "l114_sq.json"
            ledger_sq.write_text(json.dumps({task_114: entry, pr_114: entry}), encoding="utf-8")
            stub.files = _files_for(self.mirror_root / f"{SHORT}.git", self.shas["squash_main"], self.shas["child_synced_squash"])
            stub.pr = _pr_doc(114, self.shas["child_synced_squash"], self.shas["squash_main"], base_ref="main")
            sq = self._run(stub, ledger_sq, num=114, task_key=task_114)
            self.assertEqual(sq["reason"], "old_base_or_parent_not_integrated_in_target_base")
        finally:
            stub.close()

    def test_negative_git_integrity_cases_fail_closed(self) -> None:
        cases = (
            ("conflict_head", "new_base", "contribution_diff_changed"),
            ("chmod_head", "new_base", "contribution_diff_changed"),
            ("drop_head", "new_base", "contribution_diff_changed"),
            ("extra_head", "new_base", "contribution_diff_changed"),
            ("rebased_head", "new_base", "approved_head_not_ancestor_of_new_head"),
            ("synced_head", "overlap_base", "target_base_not_included_in_new_head"),
        )
        for head_k, base_k, exp_reason in cases:
            with self.subTest(head=head_k, base=base_k):
                ledger = self.td / f"neg_{head_k}.json"
                ledger.write_text(json.dumps(_pr112_ledger_entry(self.shas)), encoding="utf-8")
                files = _files_for(self.mirror_root / f"{SHORT}.git", self.shas[base_k], self.shas[head_k])
                stub = _StubGh(pr=_pr_doc(112, self.shas[head_k], self.shas[base_k]), files=files, checks={self.shas["approved"]: [_trusted_check()]})
                try:
                    res = self._run(stub, ledger)
                    self.assertFalse(res["approved"])
                    self.assertEqual(res["reason"], exp_reason)
                    self.assertEqual(stub.agent_calls, [])
                    self.assertEqual(stub.posted, [])
                finally:
                    stub.close()
        # Preimage OID mismatch: main modified core.py, merge kept postimage x=2
        pre_shas = {**self.shas, "approved": self.shas["mod_approved"]}
        ledger_p = self.td / "neg_preimage.json"
        ledger_p.write_text(json.dumps(_pr112_ledger_entry(pre_shas, status="approved")), encoding="utf-8")
        files_p = _files_for(self.mirror_root / f"{SHORT}.git", self.shas["main_mod_base"], self.shas["preimage_mismatch_head"])
        stub_p = _StubGh(pr=_pr_doc(112, self.shas["preimage_mismatch_head"], self.shas["main_mod_base"]), files=files_p, checks={self.shas["mod_approved"]: [_trusted_check()]})
        try:
            res_p = self._run(stub_p, ledger_p)
            self.assertEqual(res_p["reason"], "contribution_diff_changed")
            self.assertEqual(stub_p.agent_calls, [])
        finally:
            stub_p.close()

    def test_negative_evidence_holds_self_approval_and_live_ref(self) -> None:
        files = _files_for(self.mirror_root / f"{SHORT}.git", self.shas["new_base"], self.shas["synced_head"])
        bad_cases = (
            ("wrong_hold", _pr112_ledger_entry(self.shas, reason="round_2_needs_more_work"), _pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), [_trusted_check()], "google", "ledger_hold_ineligible:round_2_needs_more_work"),
            ("missing_check", _pr112_ledger_entry(self.shas), _pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), [], "google", "trusted_review_check_missing"),
            ("wrong_app", _pr112_ledger_entry(self.shas), _pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), [_trusted_check(app_id=999)], "google", "trusted_review_check_missing"),
            ("self_approval", _pr112_ledger_entry(self.shas), _pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), [_trusted_check(author="anthropic")], "anthropic", "ledger_candidate_self_approval"),
            ("hold_label", _pr112_ledger_entry(self.shas), _pr_doc(112, self.shas["synced_head"], self.shas["new_base"], labels=[{"name": "do-not-merge"}]), [_trusted_check()], "google", "hold_label_present"),
            ("cross_repo", _pr112_ledger_entry(self.shas), _pr_doc(112, self.shas["synced_head"], self.shas["new_base"], repo="evil/sov-qa"), [_trusted_check()], "google", "cross_repo_pr_forbidden"),
            ("check_author_mismatch", _pr112_ledger_entry(self.shas), _pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), [_trusted_check(author="openai")], "google", "trusted_check_author_family_mismatch"),
            ("check_seat_missing", _pr112_ledger_entry(self.shas), _pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), [{"id": 102, "name": "sov-qa/review", "status": "completed", "conclusion": "success", "app": {"id": SOVWORKS_REVIEWER_APP_ID}, "completed_at": "2026-12-18T12:00:00Z", "output": {"summary": "Direct PR review (author family: `google`, round `2/2`)"}}], "google", "trusted_check_seat_evidence_missing"),
            ("revoked_ledger", {TASK_112: {**_pr112_ledger_entry(self.shas, status="approved")[TASK_112], "revoked": True}, PR_112: {**_pr112_ledger_entry(self.shas, status="approved")[PR_112], "revoked": True}}, _pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), [_trusted_check()], "google", "ledger_entry_held_or_revoked"),
            ("approved_rejected", {TASK_112: {**_pr112_ledger_entry(self.shas, status="approved")[TASK_112], "rejected_shas": [self.shas["approved"]]}, PR_112: {**_pr112_ledger_entry(self.shas, status="approved")[PR_112], "rejected_shas": [self.shas["approved"]]}}, _pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), [_trusted_check()], "google", "ledger_approved_sha_rejected"),
        )
        for name, ldata, pr_doc, chk, author, exp_reason in bad_cases:
            with self.subTest(case=name):
                ledger = self.td / f"ev_{name}.json"
                ledger.write_text(json.dumps(ldata), encoding="utf-8")
                stub = _StubGh(pr=pr_doc, files=files, checks={self.shas["approved"]: chk})
                try:
                    res = self._run(stub, ledger, author=author)
                    self.assertFalse(res["approved"])
                    self.assertEqual(res["reason"], exp_reason)
                    self.assertEqual(stub.agent_calls, [])
                    self.assertEqual(stub.posted, [])
                finally:
                    stub.close()
        # Transient check fetch error and live PR ref drift stay retryable without poisoning ledger
        ledger_t = self.td / "transient.json"
        ledger_t.write_text(json.dumps(_pr112_ledger_entry(self.shas, status="approved")), encoding="utf-8")
        stub_t = _StubGh(pr=_pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), files=files, checks={}, fail_checks=True)
        try:
            res_t = self._run(stub_t, ledger_t)
            self.assertTrue(res_t.get("retryable"))
            self.assertEqual(json.loads(ledger_t.read_text(encoding="utf-8"))[TASK_112]["status"], "approved")
        finally:
            stub_t.close()
        # Missing mirror on cap-held PR stays retryable without poisoning ledger
        ledger_m = self.td / "no_mirror.json"
        ledger_m.write_text(json.dumps(_pr112_ledger_entry(self.shas)), encoding="utf-8")
        stub_m = _StubGh(pr=_pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), files=files, checks={self.shas["approved"]: [_trusted_check()]})
        try:
            res_m = self._run(stub_m, ledger_m, mirror_root=self.td / "no-such-mirror")
            self.assertTrue(res_m.get("retryable"))
            self.assertEqual(res_m["reason"], "mirror_unavailable")
        finally:
            stub_m.close()
        pr_changed = _pr_doc(112, self.shas["conflict_head"], self.shas["new_base"])
        stub_r = _StubGh(pr=_pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), files=files, checks={self.shas["approved"]: [_trusted_check()]}, pr_seq=[_pr_doc(112, self.shas["synced_head"], self.shas["new_base"]), pr_changed])
        try:
            res_r = self._run(stub_r, ledger_t)
            self.assertTrue(res_r.get("retryable"))
            self.assertEqual(res_r["reason"], "live_pr_ref_changed")
            self.assertEqual(stub_r.posted, [])
        finally:
            stub_r.close()


if __name__ == "__main__":
    unittest.main()
