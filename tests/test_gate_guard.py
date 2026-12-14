"""Regression tests for gate/budget/quality/CI config self-edit protection."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Self
from unittest import mock

from sov_qa import policy
from sov_qa.quality_gate import check_gate_tamper, find_gate_tamper_paths
from sov_qa.review_direct import review_direct_pr


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@local", *args],
        cwd=str(cwd), capture_output=True, text=True, check=True,
    )
    return proc.stdout.strip()


def _init_repo(td: Path) -> tuple[Path, str]:
    repo = td / "repo"
    repo.mkdir()
    _git(repo, "init")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "sov_budget.toml").write_text("schema_version = 1\nbase_statements = 600\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n\n[tool.ruff]\nline-length = 100\n',
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "--no-gpg-sign", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


class TestGateTamperGuard(unittest.TestCase):
    def test_blocks_sov_budget_and_quality_config_edits_without_human_approval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, base = _init_repo(Path(td))
            (repo / "sov_budget.toml").write_text(
                "schema_version = 1\nbase_statements = 600\nmax_cognitive_complexity = 99\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "--no-gpg-sign", "-m", "loosen protected complexity")

            blocked = check_gate_tamper(repo, base)
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked["reason"], "gate_config_self_edit_requires_human_approval")
            self.assertIn("sov_budget.toml", blocked["tampered_files"])

            bot_blocked = check_gate_tamper(repo, base, human_approved_by="sovworks-builder[bot]")
            self.assertFalse(bot_blocked["ok"])

            approved = check_gate_tamper(repo, base, human_approved_by="markcromwell")
            self.assertTrue(approved["ok"])
            self.assertEqual(approved["reason"], "human_approved_gate_edit")

    def test_blocks_pyproject_tool_gate_edit_but_allows_project_metadata_edit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, base = _init_repo(Path(td))
            (repo / "pyproject.toml").write_text(
                '[project]\nname = "demo"\nversion = "0.2.0"\n\n[tool.ruff]\nline-length = 100\n',
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "--no-gpg-sign", "-m", "bump version")
            self.assertTrue(check_gate_tamper(repo, base)["ok"])

            (repo / "pyproject.toml").write_text(
                '[project]\nname = "demo"\nversion = "0.2.0"\n\n[tool.ruff]\nline-length = 240\n',
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "--no-gpg-sign", "-m", "loosen ruff")
            blocked = check_gate_tamper(repo, base)
            self.assertFalse(blocked["ok"])
            self.assertIn("pyproject.toml:gate_config", blocked["tampered_files"])

            # Malformed pyproject.toml must fail closed instead of crashing
            (repo / "pyproject.toml").write_text("[tool.ruff\nbroken", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "--no-gpg-sign", "-m", "broken toml")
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
        self.assertEqual(
            tampered,
            [
                ".github/CODEOWNERS", ".github/workflows/ci.yml", "complexipy.toml",
                "docs/CODEOWNERS", "pyproject.toml:gate_config", "ruff.toml", "sov_budget.toml",
            ],
        )
        self.assertTrue(policy.is_protected_path("ruff.toml"))
        self.assertTrue(policy.is_protected_path("pyrightconfig.json"))
        self.assertTrue(policy.is_protected_path("docs/CODEOWNERS"))
        self.assertFalse(policy.is_protected_path("pyproject.toml"))

    def test_size_gate_enforces_gate_guard_when_env_base_is_set(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, base = _init_repo(Path(td))
            (repo / "sov_budget.toml").write_text(
                "schema_version = 1\nbase_statements = 600\nforbid_multi_stmt_lines = false\n",
                encoding="utf-8",
            )
            _git(repo, "add", "-A")
            _git(repo, "commit", "--no-gpg-sign", "-m", "tamper")
            with mock.patch.dict(os.environ, {"SOV_GATE_GUARD_BASE": base}, clear=False):
                rep = policy.check_size_gate(repo)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("gate_config_self_edit_requires_human_approval" in v for v in rep["violations"]))
            self.assertEqual(policy.main(["gate-guard", "--repo", str(repo), "--base", base]), 1)
            self.assertEqual(
                policy.main(["gate-guard", "--repo", str(repo), "--base", base, "--human-approver", "markcromwell"]),
                0,
            )

            # CI size-gate unblocks when GitHub PR reviews API shows exact-SHA approval by markcromwell
            head = _git(repo, "rev-parse", "HEAD")
            ev_file = Path(td) / "event.json"
            ev_file.write_text(json.dumps({"pull_request": {"number": 7, "head": {"sha": head}}}), encoding="utf-8")

            class _Resp:
                def __init__(self, body: list[dict]) -> None:
                    self._b = json.dumps(body).encode("utf-8")

                def __enter__(self) -> Self:
                    return self

                def __exit__(self, *a: object) -> None:
                    return None

                def read(self) -> bytes:
                    return self._b

            env_ci = {
                "SOV_GATE_GUARD_BASE": base,
                "GITHUB_TOKEN": "ghs_test",
                "GITHUB_REPOSITORY": "sovereignworks/demo",
                "GITHUB_EVENT_PATH": str(ev_file),
            }
            with (
                mock.patch.dict(os.environ, env_ci, clear=False),
                mock.patch("urllib.request.urlopen", return_value=_Resp([{"state": "APPROVED", "commit_id": head, "user": {"login": "markcromwell"}}])),
            ):
                self.assertTrue(policy.check_size_gate(repo)["ok"])

    def test_review_direct_pr_blocks_gate_self_edit_unless_mark_approved_head_sha(self) -> None:
        head_sha = "a" * 40
        stale_sha = "b" * 40

        class _StubGH:
            def __init__(self, reviews: list[dict]) -> None:
                self._reviews = reviews
                self.checks: list[dict] = []

            def get_pr(self, owner: str, repo: str, number: int) -> dict:
                return {
                    "number": number, "state": "open", "draft": False, "title": "Tamper", "body": "",
                    "user": {"login": "sovworks-builder[bot]"},
                    "head": {"sha": head_sha, "ref": "feat/loosen-budget"},
                    "base": {"sha": stale_sha, "ref": "main"},
                }

            def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict]:
                return [{"filename": "sov_budget.toml", "previous_filename": "", "status": "modified", "patch": "@@ -1 +1 @@\n+cap = 9999"}]

            def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict]:
                return self._reviews

            def create_check_run(self, owner: str, repo: str, **kw: object) -> dict:
                self.checks.append(kw)
                return {"id": 1}

        class _StubAgent:
            def call_and_wait(self, payload: dict) -> dict:
                return {
                    "id": "call-rev-1", "state": "done", "family": "anthropic",
                    "answer": json.dumps({"verdict": "APPROVE", "summary": "ok", "findings": []}),
                }

        enrolled = {"owner": "sovereignworks", "direct_review_repos": ("sov-canary",)}

        # 1. No human review -> fails closed with failure check run
        gh_none = _StubGH([])
        r1 = review_direct_pr(
            repo_slug="sovereignworks/sov-canary", pr_number=99, enrolled=enrolled,
            gh=gh_none, agent=_StubAgent(), author_family="google", mirror_root=None,  # type: ignore[arg-type]
        )
        self.assertFalse(r1["approved"])
        self.assertEqual(r1["reason"], "gate_config_self_edit_requires_human_approval")
        self.assertEqual(gh_none.checks[0]["conclusion"], "failure")

        # 2. Stale approval on OLD sha -> STILL fails closed!
        gh_stale = _StubGH([{"state": "APPROVED", "commit_id": stale_sha, "user": {"login": "markcromwell"}}])
        r2 = review_direct_pr(
            repo_slug="sovereignworks/sov-canary", pr_number=99, enrolled=enrolled,
            gh=gh_stale, agent=_StubAgent(), author_family="google", mirror_root=None,  # type: ignore[arg-type]
        )
        self.assertFalse(r2["approved"])
        self.assertEqual(r2["reason"], "gate_config_self_edit_requires_human_approval")

        # 3. Exact-SHA approval by markcromwell -> proceeds to normal cross-family review!
        gh_ok = _StubGH([{"state": "APPROVED", "commit_id": head_sha, "user": {"login": "markcromwell"}}])
        r3 = review_direct_pr(
            repo_slug="sovereignworks/sov-canary", pr_number=99, enrolled=enrolled,
            gh=gh_ok, agent=_StubAgent(), author_family="google", mirror_root=None,  # type: ignore[arg-type]
        )
        self.assertTrue(r3["approved"])
        self.assertEqual(gh_ok.checks[0]["conclusion"], "success")

    def test_size_gate_allows_owner_workflow_pr_without_self_review_and_blocks_spoof_mixed_changed_and_ordinary_failures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, base = _init_repo(root)
            (repo / ".github" / "workflows").mkdir(parents=True)
            (repo / ".github" / "workflows" / "ci.yml").write_text("name: ci\non: [pull_request]\n", encoding="utf-8")
            _git(repo, "add", "-A")
            # Intentionally use non-owner git author text to prove git author text is never trusted
            _git(repo, "commit", "--no-gpg-sign", "-m", "add ci workflow")
            head = _git(repo, "rev-parse", "HEAD")

            ev_file = root / "pr_event.json"
            def _write_ev(*, action: str = "opened", sender: str = "markcromwell", pr_user: str = "markcromwell", head_sha: str = head, base_sha: str = base, head_repo: str = "sovereignworks/demo") -> None:
                ev_file.write_text(json.dumps({
                    "action": action,
                    "sender": {"login": sender},
                    "pull_request": {
                        "number": 18,
                        "user": {"login": pr_user},
                        "head": {"sha": head_sha, "ref": "ci/factory-qa-gates", "repo": {"full_name": head_repo}},
                        "base": {"sha": base_sha, "ref": "main", "repo": {"full_name": "sovereignworks/demo"}},
                    },
                }), encoding="utf-8")

            base_env = {
                "SOV_GATE_GUARD_BASE": base,
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_ACTOR": "markcromwell",
                "GITHUB_EVENT_PATH": str(ev_file),
                "GITHUB_TOKEN": "",
            }

            # 1. Owner-opened & owner-synchronized workflow-only PR passes with NO GITHUB_TOKEN / NO self-review
            for act in ("opened", "synchronize"):
                _write_ev(action=act)
                with mock.patch.dict(os.environ, base_env, clear=False):
                    rep = policy.check_size_gate(repo)
                self.assertTrue(rep["ok"], f"{act} failed: {rep}")

            # 2. GitHub Actions synthetic 2-parent merge commit (refs/pull/N/merge) also verifies exact base + pr head
            _git(repo, "checkout", "-b", "pr-merge", base)
            (repo / "unrelated.txt").write_text("base advance\n", encoding="utf-8")
            _git(repo, "add", "unrelated.txt")
            _git(repo, "commit", "--no-gpg-sign", "-m", "advance base")
            merge_base = _git(repo, "rev-parse", "HEAD")
            _git(repo, "merge", "--no-ff", "--no-gpg-sign", head, "-m", "merge pr")
            _write_ev(action="synchronize", head_sha=head, base_sha=merge_base)
            with mock.patch.dict(os.environ, {**base_env, "SOV_GATE_GUARD_BASE": merge_base}, clear=False):
                self.assertTrue(policy.check_size_gate(repo)["ok"])
            _git(repo, "checkout", head)

            # 3. Bot push onto owner PR (even if git author text is spoofed as markcromwell!) -> BLOCKED
            (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")
            _git(repo, "add", "app.py")
            subprocess.run(
                ["git", "-c", "user.name=markcromwell", "-c", "user.email=markcromwell@users.noreply.github.com", "commit", "--no-gpg-sign", "-m", "bot spoof"],
                cwd=str(repo), check=True, capture_output=True,
            )
            head2 = _git(repo, "rev-parse", "HEAD")
            _write_ev(action="synchronize", sender="sovworks-builder[bot]", pr_user="markcromwell", head_sha=head2)
            with mock.patch.dict(os.environ, {**base_env, "GITHUB_ACTOR": "sovworks-builder[bot]"}, clear=False):
                self.assertFalse(policy.check_size_gate(repo)["ok"])
            # Human re-run of bot push (GITHUB_ACTOR=markcromwell, sender still bot) -> STILL BLOCKED
            with mock.patch.dict(os.environ, base_env, clear=False):
                self.assertFalse(policy.check_size_gate(repo)["ok"])
            # Reopened event cannot bless a head -> BLOCKED
            _write_ev(action="reopened", sender="markcromwell", pr_user="markcromwell", head_sha=head2)
            with mock.patch.dict(os.environ, base_env, clear=False):
                self.assertFalse(policy.check_size_gate(repo)["ok"])
            # Changed head (event sha != checked-out HEAD) -> BLOCKED
            _write_ev(action="synchronize", sender="markcromwell", pr_user="markcromwell", head_sha=head)
            with mock.patch.dict(os.environ, base_env, clear=False):
                self.assertFalse(policy.check_size_gate(repo)["ok"])
            # Missing attribution / fork PR -> BLOCKED
            _write_ev(action="synchronize", sender="", pr_user="markcromwell", head_sha=head2)
            with mock.patch.dict(os.environ, base_env, clear=False):
                self.assertFalse(policy.check_size_gate(repo)["ok"])
            _write_ev(action="synchronize", sender="markcromwell", pr_user="markcromwell", head_sha=head2, head_repo="fork/demo")
            with mock.patch.dict(os.environ, base_env, clear=False):
                self.assertFalse(policy.check_size_gate(repo)["ok"])
            _write_ev(action="synchronize", sender="markcromwell", pr_user="markcromwell", head_sha=head2, head_repo="")
            with mock.patch.dict(os.environ, base_env, clear=False):
                self.assertFalse(policy.check_size_gate(repo)["ok"])

            # 4. Mixed protected edit (.github/workflows/ci.yml + sov_budget.toml) -> STILL BLOCKED
            (repo / "sov_budget.toml").write_text("schema_version = 1\nbase_statements = 9999\n", encoding="utf-8")
            _git(repo, "add", "sov_budget.toml")
            _git(repo, "commit", "--no-gpg-sign", "-m", "mixed protected")
            head3 = _git(repo, "rev-parse", "HEAD")
            _write_ev(action="synchronize", sender="markcromwell", pr_user="markcromwell", head_sha=head3)
            with mock.patch.dict(os.environ, base_env, clear=False):
                rep_mixed = policy.check_size_gate(repo)
            self.assertFalse(rep_mixed["ok"])
            self.assertTrue(any("gate_config_self_edit_requires_human_approval" in v for v in rep_mixed["violations"]))

            # 5. Ordinary size-gate violation still fails even on an owner workflow PR
            _git(repo, "checkout", head)
            (repo / "app.py").write_text("BLOB = '''" + ("\n" * 45) + "'''\n", encoding="utf-8")
            _git(repo, "add", "app.py")
            _git(repo, "commit", "--no-gpg-sign", "-m", "ordinary violation")
            head4 = _git(repo, "rev-parse", "HEAD")
            _write_ev(action="synchronize", sender="markcromwell", pr_user="markcromwell", head_sha=head4)
            with mock.patch.dict(os.environ, base_env, clear=False):
                rep_ord = policy.check_size_gate(repo)
            self.assertFalse(rep_ord["ok"])
            self.assertTrue(any("inline_blob" in v for v in rep_ord["violations"]))
            self.assertFalse(any("gate_config_self_edit_requires_human_approval" in v for v in rep_ord["violations"]))

    def test_review_direct_pr_owner_workflow_activity_attribution_and_adversarial_blocks(self) -> None:
        head_sha, old_sha = "a" * 40, "b" * 40
        enrolled = {"owner": "sovereignworks", "direct_review_repos": ("sov-workflow",)}

        class _StubGH:
            def __init__(self, *, pr_user: str = "markcromwell", patches: list[dict], activities: list[dict] | Exception, head_repo: str = "sovereignworks/sov-workflow") -> None:
                self._pr_user, self._patches, self._activities, self._head_repo = pr_user, patches, activities, head_repo
                self.checks: list[dict] = []

            def get_pr(self, owner: str, repo: str, number: int) -> dict:
                return {
                    "number": number, "state": "open", "draft": False, "title": "CI", "body": "",
                    "user": {"login": self._pr_user},
                    "head": {"sha": head_sha, "ref": "ci/factory-qa-gates", "repo": {"full_name": self._head_repo}},
                    "base": {"sha": old_sha, "ref": "main", "repo": {"full_name": "sovereignworks/sov-workflow"}},
                }

            def list_pr_file_patches(self, owner: str, repo: str, number: int) -> list[dict]:
                return self._patches

            def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict]:
                return []

            def list_repo_activities(self, owner: str, repo: str, *, ref: str = "", per_page: int = 30) -> list[dict]:
                if isinstance(self._activities, Exception):
                    raise self._activities
                return self._activities

            def create_check_run(self, owner: str, repo: str, **kw: object) -> dict:
                self.checks.append(kw)
                return {"id": 1}

        class _StubAgent:
            def __init__(self, verdict: str = "APPROVE") -> None:
                self._verdict = verdict
                self._idx = 0

            def call_and_wait(self, payload: dict) -> dict:
                fams = ("anthropic", "openai", "xai")
                fam = fams[self._idx % len(fams)]
                self._idx += 1
                findings = [] if self._verdict == "APPROVE" else [{"severity": "high", "issue": "Broken CI step", "evidence": ".github/workflows/ci.yml:1 missing checkout"}]
                return {
                    "id": f"call-rev-{self._idx}", "state": "done", "family": fam,
                    "answer": json.dumps({"verdict": self._verdict, "summary": "checked", "findings": findings}),
                }

        wf_patch = [{"filename": ".github/workflows/ci.yml", "previous_filename": "", "status": "added", "patch": "@@ -0,0 +1 @@\n+name: ci"}]
        mixed_patch = wf_patch + [{"filename": "sov_budget.toml", "previous_filename": "", "status": "modified", "patch": "@@ -1 +1 @@\n+cap = 9999"}]
        owner_act = [{"activity_type": "branch_creation", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {"login": "markcromwell"}}]

        # 1. Owner workflow-only PR with matching owner branch activity -> runs independent cross-family review & approves
        gh_ok = _StubGH(patches=wf_patch, activities=owner_act)
        r_ok = review_direct_pr(repo_slug="sovereignworks/sov-workflow", pr_number=18, enrolled=enrolled, gh=gh_ok, agent=_StubAgent("APPROVE"), author_family="google", mirror_root=None)  # type: ignore[arg-type]
        self.assertTrue(r_ok["approved"])
        self.assertEqual(r_ok["reviewer_families"], ["anthropic"])
        self.assertEqual(gh_ok.checks[0]["conclusion"], "success")

        # 1b. Owner force-push restoring a SHA previously pushed by a bot -> latest owner push governs & passes
        restored_acts = [
            {"activity_type": "force_push", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {"login": "markcromwell"}},
            {"activity_type": "force_push", "ref": "refs/heads/ci/factory-qa-gates", "after": old_sha, "actor": {"login": "markcromwell"}},
            {"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {"login": "sovworks-builder[bot]"}},
        ]
        gh_restored = _StubGH(patches=wf_patch, activities=restored_acts)
        r_restored = review_direct_pr(repo_slug="sovereignworks/sov-workflow", pr_number=18, enrolled=enrolled, gh=gh_restored, agent=_StubAgent("APPROVE"), author_family="google", mirror_root=None)  # type: ignore[arg-type]
        self.assertTrue(r_restored["approved"])

        # 2. Independent reviewer rejection still blocks an owner workflow PR
        gh_rej = _StubGH(patches=wf_patch, activities=owner_act)
        r_rej = review_direct_pr(repo_slug="sovereignworks/sov-workflow", pr_number=18, enrolled=enrolled, gh=gh_rej, agent=_StubAgent("CHANGES_REQUESTED"), author_family="google", mirror_root=None)  # type: ignore[arg-type]
        self.assertFalse(r_rej["approved"])
        self.assertEqual(gh_rej.checks[0]["conclusion"], "action_required")

        # 3. Adversarial blocks: later bot push, bot PR author, mixed protected edits, changed head, missing/error attribution, fork PR
        blocked_cases = [
            ("bot_later_push", _StubGH(patches=wf_patch, activities=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {"login": "sovworks-builder[bot]"}}])),
            ("bot_pr_author", _StubGH(pr_user="sovworks-builder[bot]", patches=wf_patch, activities=owner_act)),
            ("mixed_protected", _StubGH(patches=mixed_patch, activities=owner_act)),
            ("changed_head", _StubGH(patches=wf_patch, activities=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": old_sha, "actor": {"login": "markcromwell"}}])),
            ("missing_activities", _StubGH(patches=wf_patch, activities=[])),
            ("missing_actor", _StubGH(patches=wf_patch, activities=[{"activity_type": "push", "ref": "refs/heads/ci/factory-qa-gates", "after": head_sha, "actor": {}}])),
            ("api_error", _StubGH(patches=wf_patch, activities=RuntimeError("403"))),
            ("fork_pr", _StubGH(patches=wf_patch, activities=owner_act, head_repo="fork/sov-workflow")),
            ("missing_head_repo", _StubGH(patches=wf_patch, activities=owner_act, head_repo="")),
        ]
        for label, gh_bad in blocked_cases:
            res = review_direct_pr(repo_slug="sovereignworks/sov-workflow", pr_number=18, enrolled=enrolled, gh=gh_bad, agent=_StubAgent("APPROVE"), author_family="google", mirror_root=None)  # type: ignore[arg-type]
            self.assertFalse(res["approved"], label)
            self.assertEqual(res["reason"], "gate_config_self_edit_requires_human_approval", label)


if __name__ == "__main__":
    unittest.main()
