"""Regression tests for gate/budget/quality/CI config self-edit protection."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from sov_qa import policy
from sov_qa.quality_gate import check_gate_tamper, find_gate_tamper_paths
from sov_qa.review_direct import review_direct_pr


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@local", *args], cwd=str(cwd), capture_output=True, text=True, check=True).stdout.strip()


def _commit(repo: Path, rel: str, content: str, msg: str) -> str:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    _git(repo, "add", rel)
    _git(repo, "commit", "--no-gpg-sign", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _init_repo(td: Path) -> tuple[Path, str]:
    repo = td / "repo"
    repo.mkdir()
    _git(repo, "init")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "sov_budget.toml").write_text("schema_version = 1\nbase_statements = 600\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n\n[tool.ruff]\nline-length = 100\n', encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "--no-gpg-sign", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


@contextmanager
def _json_server(handler_fn: Callable[[str, str], tuple[int, Any]]) -> Iterator[str]:
    class _H(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            status, payload = handler_fn(self.path, str(self.headers.get("Authorization") or ""))
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, format: str, *args: object) -> None:
            del format, args
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


class _ReviewStubGH:
    def __init__(self, *, head_sha: str, base_sha: str, patches: list[dict], reviews: list[dict] | None = None, activities: list[dict] | Exception | None = None, pr_user: str = "sovworks-builder[bot]", head_ref: str = "feat/loosen-budget", head_repo: str = "sovereignworks/sov-workflow", base_repo: str = "sovereignworks/sov-workflow") -> None:
        self._head_sha, self._base_sha, self._patches, self._reviews, self._activities = head_sha, base_sha, patches, reviews or [], activities
        self._pr_user, self._head_ref, self._head_repo, self._base_repo = pr_user, head_ref, head_repo, base_repo
        self.checks: list[dict] = []

    def get_pr(self, owner: str, repo: str, number: int) -> dict:
        return {"number": number, "state": "open", "draft": False, "title": "PR", "body": "", "user": {"login": self._pr_user}, "head": {"sha": self._head_sha, "ref": self._head_ref, "repo": {"full_name": self._head_repo}}, "base": {"sha": self._base_sha, "ref": "main", "repo": {"full_name": self._base_repo}}}

    def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict]:
        return self._patches

    def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict]:
        return self._reviews

    def list_repo_activities(self, owner: str, repo: str, *, ref: str = "", per_page: int = 30) -> list[dict]:
        if isinstance(self._activities, Exception):
            raise self._activities
        return list(self._activities or [])

    def create_check_run(self, owner: str, repo: str, **kw: object) -> dict:
        self.checks.append(kw)
        return {"id": 1}


class _ReviewStubAgent:
    def __init__(self, verdict: str = "APPROVE") -> None:
        self._verdict, self._idx = verdict, 0

    def call_and_wait(self, payload: dict) -> dict:
        fam = ("anthropic", "openai", "xai")[self._idx % 3]
        self._idx += 1
        findings = [] if self._verdict == "APPROVE" else [{"severity": "high", "issue": "Broken CI step", "evidence": ".github/workflows/ci.yml:1 missing checkout"}]
        return {"id": f"call-rev-{self._idx}", "state": "done", "family": fam, "answer": json.dumps({"verdict": self._verdict, "summary": "checked", "findings": findings})}


class TestGateTamperGuard(unittest.TestCase):
    def test_blocks_sov_budget_and_quality_config_edits_without_human_approval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, base = _init_repo(Path(td))
            _commit(repo, "sov_budget.toml", "schema_version = 1\nbase_statements = 600\nmax_cognitive_complexity = 99\n", "loosen")
            blocked = check_gate_tamper(repo, base)
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked["reason"], "gate_config_self_edit_requires_human_approval")
            self.assertIn("sov_budget.toml", blocked["tampered_files"])
            self.assertFalse(check_gate_tamper(repo, base, human_approved_by="sovworks-builder[bot]")["ok"])
            approved = check_gate_tamper(repo, base, human_approved_by="markcromwell")
            self.assertTrue(approved["ok"] and approved["reason"] == "human_approved_gate_edit")

    def test_blocks_pyproject_tool_gate_edit_but_allows_project_metadata_edit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, base = _init_repo(Path(td))
            _commit(repo, "pyproject.toml", '[project]\nname = "demo"\nversion = "0.2.0"\n\n[tool.ruff]\nline-length = 100\n', "bump")
            self.assertTrue(check_gate_tamper(repo, base)["ok"])
            _commit(repo, "pyproject.toml", '[project]\nname = "demo"\nversion = "0.2.0"\n\n[tool.ruff]\nline-length = 240\n', "loosen")
            blocked = check_gate_tamper(repo, base)
            self.assertFalse(blocked["ok"])
            self.assertIn("pyproject.toml:gate_config", blocked["tampered_files"])
            _commit(repo, "pyproject.toml", "[tool.ruff\nbroken", "broken toml")
            broken = check_gate_tamper(repo, base)
            self.assertFalse(broken["ok"])
            self.assertIn("pyproject.toml:gate_config", broken["tampered_files"])

    def test_blocks_ci_workflow_codeowners_ruff_deep_pyproject_and_rename_evasion(self) -> None:
        tampered = find_gate_tamper_paths([
            {"filename": "renamed_budget.toml", "previous_filename": "sov_budget.toml", "patch": ""},
            {"filename": ".github/workflows/ci.yml", "previous_filename": "", "patch": ""},
            {"filename": ".github/CODEOWNERS", "previous_filename": "", "patch": ""},
            {"filename": "docs/CODEOWNERS", "previous_filename": "", "patch": ""},
            {"filename": "ruff.toml", "previous_filename": "", "patch": ""},
            {"filename": "complexipy.toml", "previous_filename": "", "patch": ""},
            {"filename": "pyproject.toml", "previous_filename": "", "patch": "@@ -40 +40 @@\n-line-length = 100\n+line-length = 240"},
        ])
        self.assertEqual(tampered, [".github/CODEOWNERS", ".github/workflows/ci.yml", "complexipy.toml", "docs/CODEOWNERS", "pyproject.toml:gate_config", "ruff.toml", "sov_budget.toml"])
        self.assertTrue(policy.is_protected_path("ruff.toml") and policy.is_protected_path("pyrightconfig.json") and policy.is_protected_path("docs/CODEOWNERS"))
        self.assertFalse(policy.is_protected_path("pyproject.toml"))

    def test_size_gate_enforces_gate_guard_when_env_base_is_set(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, base = _init_repo(Path(td))
            head = _commit(repo, "sov_budget.toml", "schema_version = 1\nbase_statements = 600\nforbid_multi_stmt_lines = false\n", "tamper")
            with mock.patch.dict(os.environ, {"SOV_GATE_GUARD_BASE": base}, clear=False):
                rep = policy.check_size_gate(repo)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("gate_config_self_edit_requires_human_approval" in v for v in rep["violations"]))
            self.assertEqual(policy.main(["gate-guard", "--repo", str(repo), "--base", base]), 1)
            self.assertEqual(policy.main(["gate-guard", "--repo", str(repo), "--base", base, "--human-approver", "markcromwell"]), 0)
            ev_file = Path(td) / "event.json"
            ev_file.write_text(json.dumps({"pull_request": {"number": 7, "head": {"sha": head}}}), encoding="utf-8")
            with _json_server(lambda _p, _a: (200, [{"state": "APPROVED", "commit_id": head, "user": {"login": "markcromwell"}}])) as api_url:
                env_ci = {"SOV_GATE_GUARD_BASE": base, "GITHUB_TOKEN": "ghs_test", "GITHUB_REPOSITORY": "sovereignworks/demo", "GITHUB_EVENT_PATH": str(ev_file), "GITHUB_API_URL": api_url}
                with mock.patch.dict(os.environ, env_ci, clear=False):
                    self.assertTrue(policy.check_size_gate(repo)["ok"])

    def test_review_direct_pr_blocks_gate_self_edit_unless_mark_approved_head_sha(self) -> None:
        head_sha, stale_sha = "a" * 40, "b" * 40
        patch = [{"filename": "sov_budget.toml", "previous_filename": "", "status": "modified", "patch": "@@ -1 +1 @@\n+cap = 9999"}]
        enrolled = {"owner": "sovereignworks", "direct_review_repos": ("sov-canary",)}

        gh_none = _ReviewStubGH(head_sha=head_sha, base_sha=stale_sha, patches=patch, reviews=[])
        r1 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=99, enrolled=enrolled, gh=gh_none, agent=_ReviewStubAgent(), author_family="google", mirror_root=None)  # type: ignore[arg-type]
        self.assertFalse(r1["approved"])
        self.assertEqual(r1["reason"], "gate_config_self_edit_requires_human_approval")
        self.assertEqual(gh_none.checks[0]["conclusion"], "failure")

        gh_stale = _ReviewStubGH(head_sha=head_sha, base_sha=stale_sha, patches=patch, reviews=[{"state": "APPROVED", "commit_id": stale_sha, "user": {"login": "markcromwell"}}])
        r2 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=99, enrolled=enrolled, gh=gh_stale, agent=_ReviewStubAgent(), author_family="google", mirror_root=None)  # type: ignore[arg-type]
        self.assertFalse(r2["approved"])
        self.assertEqual(r2["reason"], "gate_config_self_edit_requires_human_approval")

        gh_ok = _ReviewStubGH(head_sha=head_sha, base_sha=stale_sha, patches=patch, reviews=[{"state": "APPROVED", "commit_id": head_sha, "user": {"login": "markcromwell"}}])
        r3 = review_direct_pr(repo_slug="sovereignworks/sov-canary", pr_number=99, enrolled=enrolled, gh=gh_ok, agent=_ReviewStubAgent(), author_family="google", mirror_root=None)  # type: ignore[arg-type]
        self.assertTrue(r3["approved"])
        self.assertEqual(gh_ok.checks[0]["conclusion"], "success")

    def test_size_gate_allows_owner_workflow_pr_without_self_review_and_blocks_spoof_mixed_changed_and_ordinary_failures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, base = _init_repo(root)
            # Non-owner git author proves git author text is never trusted
            head = _commit(repo, ".github/workflows/ci.yml", "name: ci\non: [pull_request]\n", "add ci workflow")

            ev_file = root / "pr_event.json"
            def _write_ev(*, action: str = "opened", sender: str = "markcromwell", pr_user: str = "markcromwell", head_sha: str = head, base_sha: str = base, head_repo: str = "sovereignworks/demo") -> None:
                ev_file.write_text(json.dumps({"action": action, "sender": {"login": sender}, "pull_request": {"number": 18, "user": {"login": pr_user}, "head": {"sha": head_sha, "ref": "ci/factory-qa-gates", "repo": {"full_name": head_repo}}, "base": {"sha": base_sha, "ref": "main", "repo": {"full_name": "sovereignworks/demo"}}}}), encoding="utf-8")

            act_state: dict[str, Any] = {"status": 200, "body": [{"activity_type": "branch_creation", "ref": "refs/heads/ci/factory-qa-gates", "after": head, "actor": {"login": "markcromwell"}}], "paths": []}
            def _act_route(path: str, _auth: str) -> tuple[int, Any]:
                act_state["paths"].append(path)
                return (200, []) if "/reviews?" in path else (int(act_state["status"]), act_state["body"])
            with _json_server(_act_route) as api_url:
                base_env = {"SOV_GATE_GUARD_BASE": base, "GITHUB_EVENT_NAME": "pull_request", "GITHUB_ACTOR": "markcromwell", "GITHUB_EVENT_PATH": str(ev_file), "GITHUB_TOKEN": "ghs_ci", "GITHUB_REPOSITORY": "sovereignworks/demo", "GITHUB_API_URL": api_url}
                # 1. Legitimate owner opened/synchronize passes with verified owner branch push activity (no self-review)
                for act, atype in (("opened", "branch_creation"), ("synchronize", "push")):
                    act_state.update(status=200, body=[{"activity_type": atype, "ref": "refs/heads/ci/factory-qa-gates", "after": head, "actor": {"login": "markcromwell"}}])
                    _write_ev(action=act)
                    with mock.patch.dict(os.environ, base_env, clear=False):
                        rep = policy.check_size_gate(repo)
                    self.assertTrue(rep["ok"], f"{act} failed: {rep}")
                self.assertTrue(any("/repos/sovereignworks/demo/activity?ref=ci%2Ffactory-qa-gates&per_page=30" in str(p) for p in act_state["paths"]))

                # 1b. Owner-opened PR on bot-pushed branch AND ambiguous attribution (no token, empty, API error, wrong after, repo mismatch) -> HELD
                _write_ev(action="opened")
                for label, env_ov, st, body in (
                    ("bot_pushed_owner_opened", {}, 200, [{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head, "actor": {"login": "sovworks-builder[bot]"}}]),
                    ("missing_token_opened", {"GITHUB_TOKEN": ""}, 200, [{"activity_type": "branch_creation", "ref": "refs/heads/ci/factory-qa-gates", "after": head, "actor": {"login": "markcromwell"}}]),
                    ("empty_activity", {}, 200, []),
                    ("activity_api_403", {}, 403, {"message": "forbidden"}),
                    ("missing_actor", {}, 200, [{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head, "actor": {}}]),
                    ("stale_activity_sha", {}, 200, [{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": base, "actor": {"login": "markcromwell"}}]),
                    ("repo_mismatch", {"GITHUB_REPOSITORY": "sovereignworks/other"}, 200, [{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head, "actor": {"login": "markcromwell"}}]),
                ):
                    act_state.update(status=st, body=body)
                    with mock.patch.dict(os.environ, {**base_env, **env_ov}, clear=False):
                        self.assertFalse(policy.check_size_gate(repo)["ok"], label)
                _write_ev(action="synchronize")
                with mock.patch.dict(os.environ, {**base_env, "GITHUB_TOKEN": ""}, clear=False):
                    self.assertFalse(policy.check_size_gate(repo)["ok"], "missing_token_sync")

                # 2. GitHub Actions synthetic 2-parent merge commit (refs/pull/N/merge) also verifies exact base + pr head
                act_state.update(status=200, body=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head, "actor": {"login": "markcromwell"}}])
                _git(repo, "checkout", "-b", "pr-merge", base)
                merge_base = _commit(repo, "unrelated.txt", "base advance\n", "advance base")
                _git(repo, "merge", "--no-ff", "--no-gpg-sign", head, "-m", "merge pr")
                _write_ev(action="synchronize", head_sha=head, base_sha=merge_base)
                with mock.patch.dict(os.environ, {**base_env, "SOV_GATE_GUARD_BASE": merge_base}, clear=False):
                    self.assertTrue(policy.check_size_gate(repo)["ok"])
                _git(repo, "checkout", head)

                # 3. Bot push onto owner PR (even with spoofed git author) + reopened/changed/fork/missing -> BLOCKED
                (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")
                _git(repo, "add", "app.py")
                subprocess.run(["git", "-c", "user.name=markcromwell", "-c", "user.email=markcromwell@users.noreply.github.com", "commit", "--no-gpg-sign", "-m", "bot spoof"], cwd=str(repo), check=True, capture_output=True)
                head2 = _git(repo, "rev-parse", "HEAD")
                act_state.update(status=200, body=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head2, "actor": {"login": "sovworks-builder[bot]"}}])
                for ev_kw, env_ov in (
                    ({"action": "synchronize", "sender": "sovworks-builder[bot]", "head_sha": head2}, {"GITHUB_ACTOR": "sovworks-builder[bot]"}),
                    ({"action": "synchronize", "sender": "sovworks-builder[bot]", "head_sha": head2}, {}),
                    ({"action": "reopened", "sender": "markcromwell", "head_sha": head2}, {}),
                    ({"action": "synchronize", "sender": "markcromwell", "head_sha": head}, {}),
                    ({"action": "synchronize", "sender": "", "head_sha": head2}, {}),
                    ({"action": "synchronize", "sender": "markcromwell", "head_sha": head2, "head_repo": "fork/demo"}, {}),
                    ({"action": "synchronize", "sender": "markcromwell", "head_sha": head2, "head_repo": ""}, {}),
                ):
                    _write_ev(**ev_kw)  # type: ignore[arg-type]
                    with mock.patch.dict(os.environ, {**base_env, **env_ov}, clear=False):
                        self.assertFalse(policy.check_size_gate(repo)["ok"], str(ev_kw))

                # 4. Mixed protected edit (.github/workflows/ci.yml + sov_budget.toml) -> STILL BLOCKED even with owner activity
                head3 = _commit(repo, "sov_budget.toml", "schema_version = 1\nbase_statements = 9999\n", "mixed protected")
                act_state.update(status=200, body=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head3, "actor": {"login": "markcromwell"}}])
                _write_ev(action="synchronize", sender="markcromwell", pr_user="markcromwell", head_sha=head3)
                with mock.patch.dict(os.environ, base_env, clear=False):
                    rep_mixed = policy.check_size_gate(repo)
                self.assertFalse(rep_mixed["ok"])
                self.assertTrue(any("gate_config_self_edit_requires_human_approval" in v for v in rep_mixed["violations"]))

                # 5. Ordinary size-gate violation still fails even on an owner workflow PR
                _git(repo, "checkout", head)
                head4 = _commit(repo, "app.py", "BLOB = '''" + ("\n" * 45) + "'''\n", "ordinary violation")
                act_state.update(status=200, body=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head4, "actor": {"login": "markcromwell"}}])
                _write_ev(action="synchronize", sender="markcromwell", pr_user="markcromwell", head_sha=head4)
                with mock.patch.dict(os.environ, base_env, clear=False):
                    rep_ord = policy.check_size_gate(repo)
                self.assertFalse(rep_ord["ok"])
                self.assertTrue(any("inline_blob" in v for v in rep_ord["violations"]))
                self.assertFalse(any("gate_config_self_edit_requires_human_approval" in v for v in rep_ord["violations"]))

    def test_review_direct_pr_owner_workflow_activity_attribution_and_adversarial_blocks(self) -> None:
        head_sha, old_sha = "a" * 40, "b" * 40
        enrolled = {"owner": "sovereignworks", "direct_review_repos": ("sov-workflow",)}
        wf_patch = [{"filename": ".github/workflows/ci.yml", "previous_filename": "", "status": "added", "patch": "@@ -0,0 +1 @@\n+name: ci"}]
        mixed_patch = wf_patch + [{"filename": "sov_budget.toml", "previous_filename": "", "status": "modified", "patch": "@@ -1 +1 @@\n+cap = 9999"}]
        owner_act = [{"activity_type": "branch_creation", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {"login": "markcromwell"}}]

        def _mk(**kw: object) -> _ReviewStubGH:
            params: dict[str, object] = {"head_sha": head_sha, "base_sha": old_sha, "pr_user": "markcromwell", "head_ref": "ci/factory-qa-gates"}
            params.update(kw)
            return _ReviewStubGH(**params)  # type: ignore[arg-type]

        gh_ok = _mk(patches=wf_patch, activities=owner_act)
        r_ok = review_direct_pr(repo_slug="sovereignworks/sov-workflow", pr_number=18, enrolled=enrolled, gh=gh_ok, agent=_ReviewStubAgent("APPROVE"), author_family="google", mirror_root=None)  # type: ignore[arg-type]
        self.assertTrue(r_ok["approved"] and r_ok["reviewer_families"] == ["anthropic"] and gh_ok.checks[0]["conclusion"] == "success")

        restored_acts = [
            {"activity_type": "force_push", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {"login": "markcromwell"}},
            {"activity_type": "force_push", "ref": "refs/heads/ci/factory-qa-gates", "after": old_sha, "actor": {"login": "markcromwell"}},
            {"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {"login": "sovworks-builder[bot]"}},
        ]
        self.assertTrue(review_direct_pr(repo_slug="sovereignworks/sov-workflow", pr_number=18, enrolled=enrolled, gh=_mk(patches=wf_patch, activities=restored_acts), agent=_ReviewStubAgent("APPROVE"), author_family="google", mirror_root=None)["approved"])  # type: ignore[arg-type]

        gh_rej = _mk(patches=wf_patch, activities=owner_act)
        r_rej = review_direct_pr(repo_slug="sovereignworks/sov-workflow", pr_number=18, enrolled=enrolled, gh=gh_rej, agent=_ReviewStubAgent("CHANGES_REQUESTED"), author_family="google", mirror_root=None)  # type: ignore[arg-type]
        self.assertFalse(r_rej["approved"])
        self.assertEqual(gh_rej.checks[0]["conclusion"], "action_required")

        blocked_cases = [
            ("bot_later_push", _mk(patches=wf_patch, activities=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {"login": "sovworks-builder[bot]"}}])),
            ("bot_pr_author", _mk(pr_user="sovworks-builder[bot]", patches=wf_patch, activities=owner_act)),
            ("mixed_protected", _mk(patches=mixed_patch, activities=owner_act)),
            ("changed_head", _mk(patches=wf_patch, activities=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": old_sha, "actor": {"login": "markcromwell"}}])),
            ("missing_activities", _mk(patches=wf_patch, activities=[])),
            ("missing_actor", _mk(patches=wf_patch, activities=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {}}])),
            ("api_error", _mk(patches=wf_patch, activities=RuntimeError("403"))),
            ("fork_pr", _mk(patches=wf_patch, activities=owner_act, head_repo="fork/sov-workflow")),
            ("missing_head_repo", _mk(patches=wf_patch, activities=owner_act, head_repo="")),
        ]
        for label, gh_bad in blocked_cases:
            res = review_direct_pr(repo_slug="sovereignworks/sov-workflow", pr_number=18, enrolled=enrolled, gh=gh_bad, agent=_ReviewStubAgent("APPROVE"), author_family="google", mirror_root=None)  # type: ignore[arg-type]
            self.assertFalse(res["approved"], label)
            self.assertEqual(res["reason"], "gate_config_self_edit_requires_human_approval", label)

    def test_trusted_baseline_ci_approval_isolation_rerun_and_strict_merge_base(self) -> None:
        # 1. Verify ci.yml isolates credentials in PR-only gate-guard, runs test on push/merge_group, and fails test explicitly on guard failure/cancel
        ci_text = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        guard_part, test_part = ci_text.split("\n  test:\n", 1)
        self.assertTrue(all(tok in guard_part for tok in ("if: github.event_name == 'pull_request'", "pull-requests: read", "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}", "git archive", "python3 -I -W error")))
        self.assertTrue(all(tok in test_part for tok in ("needs: gate-guard", "if: ${{ always() && (!cancelled() || (github.event_name == 'pull_request' && needs.gate-guard.result != 'success')) }}", "if: ${{ always() && github.event_name == 'pull_request' && needs.gate-guard.result != 'success' }}", "MERGE_GROUP_BASE_SHA: ${{ github.event.merge_group.base_sha }}", "PUSH_BEFORE_SHA: ${{ github.event.before }}")))
        self.assertLess(test_part.index("Require gate-guard pass on pull_request"), test_part.index("actions/checkout@"))
        self.assertNotIn("pull-requests:", test_part)
        self.assertNotIn("GITHUB_TOKEN", test_part)
        # Validate exact event x guard-result matrix for job/step conditions
        for ev, gr, canc, want_run, want_fail in (("pull_request", "success", False, True, False), ("pull_request", "failure", False, True, True), ("pull_request", "cancelled", True, True, True), ("pull_request", "skipped", False, True, True), ("push", "skipped", False, True, False), ("merge_group", "skipped", False, True, False), ("push", "skipped", True, False, False)):
            runs = (not canc) or (ev == "pull_request" and gr != "success")
            fails = runs and (ev == "pull_request" and gr != "success")
            self.assertEqual((runs, fails), (want_run, want_fail), (ev, gr, canc))

        # 2. Prove trusted-baseline python3 -I blocks candidate self-tamper, honors live exact-SHA rerun, and rejects stale/mismatched HEAD
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            shutil.copytree(Path(__file__).resolve().parent.parent / "sov_qa", repo / "sov_qa", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copy2(Path(__file__).resolve().parent.parent / "sov_budget.toml", repo / "sov_budget.toml")
            _git(repo, "add", "-A")
            _git(repo, "commit", "--no-gpg-sign", "-m", "trusted base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # Candidate PR attempts to disable check_gate_tamper in HEAD!
            (repo / "sov_qa" / "ast_metrics.py").write_text("def check_gate_tamper(*a, **k):\n    return {'ok': True}\n", encoding="utf-8")
            _git(repo, "add", "sov_qa/ast_metrics.py")
            _git(repo, "commit", "--no-gpg-sign", "-m", "malicious self-bypass")
            head1 = _git(repo, "rev-parse", "HEAD")

            # Extract trusted baseline exactly like ci.yml
            trusted = root / "trusted-base"
            trusted.mkdir()
            with subprocess.Popen(["git", "archive", base_sha], cwd=str(repo), stdout=subprocess.PIPE) as arc:
                subprocess.run(["tar", "-x", "-C", str(trusted)], stdin=arc.stdout, check=True)
                assert arc.wait() == 0

            reviews_state: list[dict] = []
            seen_auth: list[str] = []
            ev_path = root / "ev.json"
            with _json_server(lambda _p, auth: (seen_auth.append(auth) or 200, reviews_state)) as api_url:
                def _run_trusted(ev_head: str, *, sender: str = "sovworks-builder[bot]", pr_user: str = "sovworks-builder[bot]") -> subprocess.CompletedProcess[str]:
                    ev_path.write_text(json.dumps({"action": "synchronize", "sender": {"login": sender}, "pull_request": {"number": 101, "user": {"login": pr_user}, "head": {"sha": ev_head, "repo": {"full_name": "sovereignworks/sov-qa"}}, "base": {"sha": base_sha, "repo": {"full_name": "sovereignworks/sov-qa"}}}}), encoding="utf-8")
                    env = {"PATH": os.environ.get("PATH", ""), "GITHUB_TOKEN": "ghs_trusted", "GITHUB_REPOSITORY": "sovereignworks/sov-qa", "GITHUB_EVENT_PATH": str(ev_path), "GITHUB_API_URL": api_url}
                    code = "import json, sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); from sov_qa.policy import check_gate_tamper, github_pr_human_approver; rep = check_gate_tamper('.', sys.argv[2], human_approved_by=github_pr_human_approver(Path('.'), 'HEAD')); print(json.dumps(rep)); raise SystemExit(0 if rep['ok'] else 1)"
                    return subprocess.run(["python3", "-I", "-W", "error", "-c", code, str(trusted), base_sha], cwd=str(repo), env=env, capture_output=True, text=True, check=False)

                r_no = _run_trusted(head1)
                self.assertEqual(r_no.returncode, 1)
                self.assertIn("sov_qa/ast_metrics.py", r_no.stdout)
                self.assertEqual(seen_auth[-1], "Bearer ghs_trusted")
                reviews_state[:] = [{"state": "APPROVED", "commit_id": base_sha, "user": {"login": "markcromwell"}}, {"state": "APPROVED", "commit_id": head1, "user": {"login": "sovworks-builder[bot]"}}]
                self.assertEqual(_run_trusted(head1).returncode, 1)
                reviews_state.append({"state": "APPROVED", "commit_id": head1, "user": {"login": "markcromwell"}})
                self.assertEqual(_run_trusted(head1).returncode, 0)
                # Mixed protected change (.github/workflows/ci.yml + sov_qa/policy.py) pushed by owner -> old approval fails closed; exact-head approval passes on rerun
                (repo / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
                (repo / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
                (repo / "sov_qa" / "policy.py").write_text("# new push\n", encoding="utf-8")
                _git(repo, "add", ".github/workflows/ci.yml", "sov_qa/policy.py")
                _git(repo, "commit", "--no-gpg-sign", "-m", "mixed protected push")
                head2 = _git(repo, "rev-parse", "HEAD")
                self.assertEqual(_run_trusted(head2, sender="markcromwell", pr_user="markcromwell").returncode, 1)
                self.assertEqual(_run_trusted(head1).returncode, 1)
                reviews_state.append({"state": "APPROVED", "commit_id": head2, "user": {"login": "markcromwell"}})
                self.assertEqual(_run_trusted(head2, sender="markcromwell", pr_user="markcromwell").returncode, 0)

            # 3. Missing merge-base fails closed in local git tamper check AND mirror review_direct_pr
            _git(repo, "reset", "--hard", base_sha)
            (repo / "sov_budget.toml").write_text((repo / "sov_budget.toml").read_text(encoding="utf-8").replace("base_statements = 600", "base_statements = 900", 1), encoding="utf-8")
            _git(repo, "add", "sov_budget.toml")
            _git(repo, "commit", "--no-gpg-sign", "-m", "advisory bump")
            adv_head = _git(repo, "rev-parse", "HEAD")
            with mock.patch("sov_qa.ast_metrics.resolve_merge_base", return_value=None):
                res_nomb = check_gate_tamper(repo, base_sha)
            self.assertFalse(res_nomb["ok"])
            self.assertIn("sov_budget.toml", res_nomb["tampered_files"])
            mirror_root = root / "mirrors"
            mirror_root.mkdir()
            _git(mirror_root, "clone", "--bare", str(repo), "demo.git")
            gh_m = _ReviewStubGH(head_sha=adv_head, base_sha=base_sha, head_repo="sovereignworks/demo", base_repo="sovereignworks/demo", patches=[{"filename": "sov_budget.toml", "previous_filename": "", "status": "modified", "patch": "@@ -1,2 +1,2 @@\n-base_statements = 600\n+base_statements = 900"}])
            with mock.patch("sov_qa.review_direct.resolve_merge_base", return_value=None):
                res_m = review_direct_pr(repo_slug="sovereignworks/demo", pr_number=101, enrolled={"owner": "sovereignworks", "direct_review_repos": ("demo",)}, gh=gh_m, agent=_ReviewStubAgent(), author_family="google", mirror_root=mirror_root)  # type: ignore[arg-type]
            self.assertFalse(res_m["approved"])
            self.assertEqual(res_m["reason"], "gate_config_self_edit_requires_human_approval")

            # 4. Execute actual ci.yml event-specific base selection for pull_request, merge_group, and push
            qg_block = test_part.split("Hard AST quality & advisory statement-budget gate\n", 1)[1].split("      - name: AST test integrity gate", 1)[0].split("        run: |\n", 1)[1]
            qg_sh = "\n".join(ln[10:] for ln in qg_block.splitlines())
            _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
            for ev_env, want_growth in (({"GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "main"}, True), ({"GITHUB_EVENT_NAME": "merge_group", "MERGE_GROUP_BASE_SHA": base_sha}, True), ({"GITHUB_EVENT_NAME": "push", "PUSH_BEFORE_SHA": base_sha}, True), ({"GITHUB_EVENT_NAME": "push", "PUSH_BEFORE_SHA": "0" * 40}, False)):
                run_qg = subprocess.run(["bash", "-euo", "pipefail", "-c", qg_sh], cwd=str(repo), env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent), **ev_env}, capture_output=True, text=True, check=False)
                self.assertEqual(run_qg.returncode, 0, f"{ev_env}: {run_qg.stderr}")
                self.assertEqual(json.loads(run_qg.stdout)["statement_growth"] is not None, want_growth, ev_env)


if __name__ == "__main__":
    unittest.main()
