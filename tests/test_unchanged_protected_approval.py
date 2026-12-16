"""Tests for unchanged-protected-content prior approval reuse across CI, reviewer, and merge paths."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from sov_qa import policy
from sov_qa.review import REVIEW_CHECK_NAME
from sov_qa.review_direct import resolve_pr_human_gate_approver, review_direct_pr
from sov_qa.routine_pr import (
    SOVWORKS_REVIEWER_APP_ID,
    RoutinePRTarget,
    reconcile_routine_pr,
)
from sov_qa.ship import GITHUB_ACTIONS_APP_ID
from tests._fixtures import StaticAgent, StubGitHub, commit_file, json_server, run_git

ENROLLED = {"owner": "sovereignworks", "direct_review_repos": ("demo",)}
BASE_A, APPR_A, HEAD_A, BASE_NEW = "1" * 40, "2" * 40, "3" * 40, "4" * 40
PROT_PATCH = [{"filename": "sov_qa/policy.py", "previous_filename": "", "status": "modified", "patch": "@@ -1 +1 @@\n+x = 1\n"}]


class _CompareStubGH(StubGitHub):
    def __init__(self, *, compare_map: dict[tuple[str, str], dict[str, Any]], **kw: Any) -> None:
        super().__init__(**kw)
        self._compare_map = dict(compare_map)

    def compare_commits_meta(self, _o: str, _r: str, base: str, head: str) -> dict[str, Any]:
        return dict(self._compare_map[(base, head)])


class TestUnchangedProtectedContentApproval(unittest.TestCase):
    def test_ci_gate_guard_reuses_unrevoked_approval_and_blocks_changed_revoked_stale_and_diverged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, repo = Path(td), Path(td) / "repo"
            repo.mkdir()
            run_git(repo, "init", "-b", "main")
            commit_file(repo, "app.py", "x = 1\n", "init app")
            commit_file(repo, "sov_qa/policy.py", "P = 1\n", "init policy")
            base = commit_file(repo, "sov_budget.toml", "schema_version = 1\nbase_statements = 600\n", "init budget")
            run_git(repo, "update-ref", "refs/remotes/origin/main", base)
            run_git(repo, "checkout", "-b", "feat")
            appr_sha = commit_file(repo, "sov_qa/policy.py", "P = 2\n", "protected edit")
            head_unchanged = commit_file(repo, "app.py", "x = 2\n", "non-protected follow-up")
            ev_path, reviews = root / "ev.json", [{"state": "APPROVED", "commit_id": appr_sha, "user": {"login": "markcromwell"}}]
            def _run(ev_base: str, ev_head: str, *, origin_ref: str = base) -> dict[str, Any]:
                run_git(repo, "update-ref", "refs/remotes/origin/main", origin_ref)
                ev_path.write_text(json.dumps({"pull_request": {"number": 42, "head": {"sha": ev_head, "repo": {"full_name": "sovereignworks/demo"}}, "base": {"sha": ev_base, "ref": "main", "repo": {"full_name": "sovereignworks/demo"}}}}), encoding="utf-8")
                with json_server(lambda _p, _a: (200, reviews)) as api_url:
                    env = {"GITHUB_TOKEN": "ghs_t", "GITHUB_REPOSITORY": "sovereignworks/demo", "GITHUB_EVENT_PATH": str(ev_path), "GITHUB_API_URL": api_url, "GITHUB_BASE_REF": "main"}
                    with mock.patch.dict(os.environ, env, clear=False):
                        return policy.check_gate_tamper(repo, ev_base, ev_head, human_approved_by=policy.github_pr_human_approver(repo, ev_head))
            # 1. Unchanged protected content on same PR & base passes
            self.assertTrue(_run(base, head_unchanged)["ok"])
            # 2. Revoked (CHANGES_REQUESTED / DISMISSED) fails closed
            reviews.append({"state": "CHANGES_REQUESTED", "commit_id": head_unchanged, "user": {"login": "markcromwell"}})
            self.assertFalse(_run(base, head_unchanged)["ok"])
            reviews[:] = [{"state": "DISMISSED", "commit_id": appr_sha, "user": {"login": "markcromwell"}}]
            self.assertFalse(_run(base, head_unchanged)["ok"])
            reviews[:] = [{"state": "APPROVED", "commit_id": appr_sha, "user": {"login": "markcromwell"}}]
            # 3. Changed protected content (ASCII + non-ASCII skills/café.md) fails closed
            head_nonascii = commit_file(repo, "skills/café.md", "new rule\n", "non-ascii protected")
            self.assertFalse(_run(base, head_nonascii)["ok"])
            run_git(repo, "reset", "--hard", head_unchanged)
            head_changed = commit_file(repo, "sov_qa/policy.py", "P = 3\n", "edit protected")
            self.assertFalse(_run(base, head_changed)["ok"])
            # 4. Non-ancestor / rewritten history on same base fails closed
            run_git(repo, "checkout", "-b", "rewritten", base)
            rewritten = commit_file(repo, "sov_qa/policy.py", "P = 2\n", "same content different commit")
            self.assertFalse(_run(base, rewritten)["ok"])
            # 5. Stale base (main advanced -> behind OR origin/main moved OR rebased) fails closed
            run_git(repo, "checkout", "main")
            new_base = commit_file(repo, "readme.txt", "main moved\n", "advance main")
            self.assertFalse(_run(new_base, head_unchanged, origin_ref=new_base)["ok"])
            self.assertFalse(_run(base, head_unchanged, origin_ref=new_base)["ok"])
            run_git(repo, "checkout", "-b", "rebased", new_base)
            rebased_head = commit_file(repo, "sov_qa/policy.py", "P = 2\n", "rebased edit")
            self.assertFalse(_run(new_base, rebased_head, origin_ref=new_base)["ok"])

    def test_direct_review_and_routine_merge_enforce_unchanged_protected_content_and_current_head_checks(self) -> None:
        cmp_ok = {(BASE_A, APPR_A): {"status": "ahead", "merge_base_sha": BASE_A, "files": []}, (BASE_A, HEAD_A): {"status": "ahead", "merge_base_sha": BASE_A, "files": []}, (APPR_A, HEAD_A): {"status": "ahead", "merge_base_sha": APPR_A, "files": [{"filename": "app.py", "previous_filename": "", "status": "modified"}]}}
        revs_ok = [{"state": "APPROVED", "commit_id": APPR_A, "user": {"login": "markcromwell"}}]
        checks_ok = {HEAD_A: [{"id": 1, "name": "gate-guard", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"}, {"id": 2, "name": "test", "app_id": GITHUB_ACTIONS_APP_ID, "status": "completed", "conclusion": "success"}, {"id": 3, "name": REVIEW_CHECK_NAME, "app_id": SOVWORKS_REVIEWER_APP_ID, "status": "completed", "conclusion": "success"}]}
        target = RoutinePRTarget(repo="sovereignworks/demo", pr_number=7, required_ci_checks=("gate-guard", "test"))
        with tempfile.TemporaryDirectory() as td:
            # 1. Direct review reuses unrevoked prior approval (including version-only pyproject.toml) AND still runs current-head reviewer
            gh_rev, ag = _CompareStubGH(head_sha=HEAD_A, base_sha=BASE_A, patches=PROT_PATCH, reviews=revs_ok, compare_map=cmp_ok), StaticAgent({"verdict": "APPROVE", "summary": "ok", "findings": []})
            res_rev = review_direct_pr(repo_slug="sovereignworks/demo", pr_number=7, enrolled=ENROLLED, gh=gh_rev, agent=ag, author_family="google", ledger_path=Path(td) / "l.json", mirror_root=None)  # type: ignore[arg-type]
            self.assertTrue(res_rev["approved"] and len(ag.prompts) == 1)
            cmp_pyp = {**cmp_ok, (APPR_A, HEAD_A): {"status": "ahead", "merge_base_sha": APPR_A, "files": [{"filename": "pyproject.toml", "previous_filename": "", "status": "modified"}]}}
            py_a, py_b, py_bad = '[project]\nversion = "0.1.0"\n[tool.ruff]\nline-length = 100\n', '[project]\nversion = "0.2.0"\n[tool.ruff]\nline-length = 100\n', '[project]\nversion = "0.2.0"\n[tool.ruff]\nline-length = 240\n'
            gh_py_ok = _CompareStubGH(head_sha=HEAD_A, base_sha=BASE_A, patches=PROT_PATCH, reviews=revs_ok, compare_map=cmp_pyp, by_ref={APPR_A: py_a, HEAD_A: py_b})
            gh_py_bad = _CompareStubGH(head_sha=HEAD_A, base_sha=BASE_A, patches=PROT_PATCH, reviews=revs_ok, compare_map=cmp_pyp, by_ref={APPR_A: py_a, HEAD_A: py_bad})
            self.assertEqual((resolve_pr_human_gate_approver(gh_py_ok, "sovereignworks", "demo", gh_py_ok.get_pr("sovereignworks", "demo", 7), HEAD_A), resolve_pr_human_gate_approver(gh_py_bad, "sovereignworks", "demo", gh_py_bad.get_pr("sovereignworks", "demo", 7), HEAD_A)), ("markcromwell", ""))
            # 2. Routine PR reconciler merges automatically on unchanged protected content + green current-head checks
            gh_m = _CompareStubGH(head_sha=HEAD_A, base_sha=BASE_A, patches=PROT_PATCH, reviews=revs_ok, checks_by_sha=checks_ok, compare_map=cmp_ok)
            res_m = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_m, gh_merge=gh_m, state_dir=None)  # type: ignore[arg-type]
            self.assertTrue(res_m["ok"] and res_m["merged"] and res_m["human_approved_by"] == "markcromwell")
            # 3. Changed protected content, revoked approval, stale base, diverged history, and 300-file truncation ALL fail closed (0 calls / 0 merges)
            bad_cases = (
                ("changed_protected", revs_ok, {**cmp_ok, (APPR_A, HEAD_A): {"status": "ahead", "merge_base_sha": APPR_A, "files": [{"filename": "sov_qa/policy.py", "previous_filename": "", "status": "modified"}]}}),
                ("revoked", [*revs_ok, {"state": "CHANGES_REQUESTED", "commit_id": HEAD_A, "user": {"login": "markcromwell"}}], cmp_ok),
                ("stale_base", revs_ok, {**cmp_ok, (BASE_A, APPR_A): {"status": "diverged", "merge_base_sha": BASE_NEW, "files": []}}),
                ("diverged_head", revs_ok, {**cmp_ok, (APPR_A, HEAD_A): {"status": "diverged", "merge_base_sha": BASE_A, "files": []}}),
                ("truncated_300", revs_ok, {**cmp_ok, (APPR_A, HEAD_A): {"status": "ahead", "merge_base_sha": APPR_A, "files": [{"filename": f"f{i}.py", "previous_filename": "", "status": "modified"} for i in range(300)]}}),
            )
            for label, revs, cmap in bad_cases:
                gh_bad = _CompareStubGH(head_sha=HEAD_A, base_sha=BASE_A, patches=PROT_PATCH, reviews=revs, checks_by_sha=checks_ok, compare_map=cmap)
                ag_bad = StaticAgent({"verdict": "APPROVE", "summary": "ok", "findings": []})
                r_bad = review_direct_pr(repo_slug="sovereignworks/demo", pr_number=7, enrolled=ENROLLED, gh=gh_bad, agent=ag_bad, author_family="google", ledger_path=Path(td) / f"{label}.json", mirror_root=None)  # type: ignore[arg-type]
                m_bad = reconcile_routine_pr(target, enrolled=ENROLLED, gh_read=gh_bad, gh_merge=gh_bad, state_dir=None)  # type: ignore[arg-type]
                self.assertEqual((r_bad["approved"], len(ag_bad.prompts), m_bad["merged"], m_bad["action"]), (False, 0, False, "held"), label)
                self.assertEqual(resolve_pr_human_gate_approver(gh_bad, "sovereignworks", "demo", gh_bad.get_pr("sovereignworks", "demo", 7), HEAD_A), "", label)
