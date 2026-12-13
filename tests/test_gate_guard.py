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
            (repo / "sov_budget.toml").write_text("schema_version = 1\nbase_statements = 9999\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "--no-gpg-sign", "-m", "loosen budget")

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
            (repo / "sov_budget.toml").write_text("schema_version = 1\nbase_statements = 5000\n", encoding="utf-8")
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


if __name__ == "__main__":
    unittest.main()
