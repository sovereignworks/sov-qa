"""Regression tests for Astra SovWorks Audit findings (High #2, High #3, Medium #1, Medium #2, telemetry)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from sov_qa import author as author_mod
from sov_qa import loop as loop_mod
from sov_qa.review import parse_verdict_json, review_pr
from sov_qa.review_direct import review_direct_pr


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), check=True, text=True, capture_output=True)
    return proc.stdout.strip()


class _FakeAuthorAgent:
    def __init__(self, work_base: Path) -> None:
        self.work_base = work_base
        self.payloads: list[dict] = []

    def call_and_wait(self, payload: dict) -> dict:
        self.payloads.append(dict(payload))
        n = len(self.payloads)
        if n == 1:
            # Round 1 adds app.py (correct) + tests/test_app.py (planted failing assertion).
            patch = (
                "diff --git a/app.py b/app.py\n"
                "new file mode 100644\n"
                "--- /dev/null\n"
                "+++ b/app.py\n"
                "@@ -0,0 +1,2 @@\n"
                "+def add(a, b):\n"
                "+    return a + b\n"
                "diff --git a/tests/test_app.py b/tests/test_app.py\n"
                "new file mode 100644\n"
                "--- /dev/null\n"
                "+++ b/tests/test_app.py\n"
                "@@ -0,0 +1,7 @@\n"
                "+import unittest\n"
                "+from app import add\n"
                "+class T(unittest.TestCase):\n"
                "+    def test_add(self):\n"
                "+        self.assertEqual(add(2, 3), 6)\n"
                "+if __name__ == '__main__':\n"
                "+    unittest.main()\n"
            )
            return {
                "id": "call-r1", "state": "done", "family": "openai",
                "workspace_base_sha": _git(self.work_base, "rev-parse", "HEAD"),
                "workspace_patch": patch, "changed_files": ["app.py", "tests/test_app.py"],
            }
        # Round 2 receives workspace_patch from round 1 and returns ONLY the incremental test fix!
        delta = (
            "diff --git a/tests/test_app.py b/tests/test_app.py\n"
            "--- a/tests/test_app.py\n"
            "+++ b/tests/test_app.py\n"
            "@@ -2,5 +2,5 @@\n"
            " from app import add\n"
            " class T(unittest.TestCase):\n"
            "     def test_add(self):\n"
            "-        self.assertEqual(add(2, 3), 6)\n"
            "+        self.assertEqual(add(2, 3), 5)\n"
            " if __name__ == '__main__':\n"
            "     unittest.main()\n"
        )
        return {
            "id": "call-r2", "state": "done", "family": "openai",
            "workspace_base_sha": "f" * 40,  # simulated ephemeral commit SHA from sov-agent base-patch apply
            "workspace_patch": delta, "changed_files": ["tests/test_app.py"],
        }


class _FakeDirectGH:
    def __init__(self, sha_by_repo: dict[str, str]) -> None:
        self.sha_by_repo = sha_by_repo
        self.checks: list[tuple[str, str]] = []

    def get_pr(self, _owner: str, short: str, pr_number: int) -> dict:
        return {
            "number": pr_number, "state": "open", "draft": False, "title": f"PR {short}",
            "body": "Direct PR", "user": {"login": "mark"},
            "head": {"ref": f"fix/{short}", "sha": self.sha_by_repo[short]},
        }

    def list_pr_file_patches(self, _owner: str, _short: str, _pr: int) -> list[dict]:
        return [{"filename": "mod.py", "status": "modified", "patch": "@@ -1 +1 @@\n-a=1\n+a=2\n"}]

    def create_check_run(self, _owner: str, short: str, **kwargs: object) -> dict:
        self.checks.append((short, str(kwargs.get("conclusion") or "")))
        return {"id": len(self.checks)}


class _BlockingDirectAgent:
    def __init__(self, repo_a_entered: threading.Event, release_repo_a: threading.Event) -> None:
        self.repo_a_entered = repo_a_entered
        self.release_repo_a = release_repo_a

    def call_and_wait(self, payload: dict) -> dict:
        repo = str(payload.get("target_repo") or "")
        if repo.endswith("/repo-a"):
            self.repo_a_entered.set()
            self.release_repo_a.wait(timeout=10.0)
            return {
                "id": "rev-a", "state": "done", "family": "anthropic",
                "answer": json.dumps({
                    "verdict": "CHANGES_REQUESTED", "summary": "bug in repo-a",
                    "findings": [{"severity": "blocker", "issue": "Crash on empty input", "evidence": "mod.py:1"}],
                }),
            }
        return {
            "id": "rev-b", "state": "done", "family": "anthropic",
            "answer": json.dumps({"verdict": "APPROVE", "summary": "clean", "findings": []}),
        }


class TestAuditFixes20261213(unittest.TestCase):
    def test_author_story_preserves_prior_patch_across_failed_test_round(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov-audit-h2-") as td:
            root = Path(td)
            bare, seed = root / "demo.git", root / "seed"
            _git(root, "init", "--bare", str(bare))
            _git(root, "clone", str(bare), str(seed))
            _git(seed, "config", "user.name", "test")
            _git(seed, "config", "user.email", "test@local")
            (seed / "sov-program.toml").write_text(
                '[commands]\ntest = ["python3", "-m", "unittest", "discover", "-s", "tests"]\n', encoding="utf-8",
            )
            (seed / "tests").mkdir()
            (seed / "tests" / "__init__.py").write_text("", encoding="utf-8")
            _git(seed, "add", "-A")
            _git(seed, "commit", "-m", "init")
            _git(seed, "push", "origin", "HEAD:main")
            _git(bare, "symbolic-ref", "HEAD", "refs/heads/main")
            base_sha = _git(seed, "rev-parse", "HEAD")

            agent = _FakeAuthorAgent(seed)
            enrolled = {"owner": "sovereignworks", "external_product_repos": ["demo"]}
            res = author_mod.author_story(
                {"id": "st-h2-001", "title": "Add helper", "body": "Implement add(a, b)", "status": "ready"},
                repo_slug="sovereignworks/demo", mirror_dir=bare, push_url=str(bare),
                enrolled=enrolled, agent=agent, max_rounds=2, require_bwrap=False,  # type: ignore[arg-type]
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["rounds"], 2)
            self.assertEqual(len(agent.payloads), 2)
            self.assertIn("workspace_patch", agent.payloads[1])
            self.assertIn("def add(a, b):", str(agent.payloads[1]["workspace_patch"]))
            self.assertEqual(agent.payloads[1]["workspace_ref"], base_sha)
            self.assertEqual(sorted(res["changed_files"]), ["app.py", "tests/test_app.py"])
            pushed = _git(bare, "show", f"{res['commit_sha']}:app.py")
            self.assertIn("return a + b", pushed)

            # End-to-end check: the multi-round authored commit MUST pass review_pr broker attestation!
            commit_msg = _git(bare, "log", "-1", "--pretty=%B", res["commit_sha"])
            delta_patch = (
                "diff --git a/tests/test_app.py b/tests/test_app.py\n"
                "--- a/tests/test_app.py\n"
                "+++ b/tests/test_app.py\n"
                "@@ -2,5 +2,5 @@\n"
                " from app import add\n"
                " class T(unittest.TestCase):\n"
                "     def test_add(self):\n"
                "-        self.assertEqual(add(2, 3), 6)\n"
                "+        self.assertEqual(add(2, 3), 5)\n"
                " if __name__ == '__main__':\n"
                "     unittest.main()\n"
            )

            class _ReviewGH:
                def get_pr(self, *_a: object) -> dict:
                    return {"number": 5, "title": "Add helper", "body": "", "head": {"ref": res["branch"], "sha": res["commit_sha"]}}

                def list_pr_files(self, *_a: object) -> list[str]:
                    return list(res["changed_files"])

                def get_commit(self, *_a: object) -> dict:
                    return {"commit": {"message": commit_msg}}

                def create_check_run(self, *_a: object, **_kw: object) -> dict:
                    return {"id": 1}

            class _ReviewAgent:
                def get_attestation(self, call_id: str) -> dict:
                    self.assertEqual(call_id, "call-r2")
                    return {
                        "state": "done", "family": "openai", "target_repo": "sovereignworks/demo",
                        "target_branch": res["branch"], "workspace_base_sha": "f" * 40,
                        "workspace_patch_sha256": hashlib.sha256(delta_patch.encode("utf-8")).hexdigest(),
                    }

                def call_and_wait(self, _p: dict) -> dict:
                    return {"id": "rev-1", "state": "done", "family": "anthropic", "answer": '{"verdict":"APPROVE","summary":"ok","findings":[]}'}

            _ReviewAgent.assertEqual = self.assertEqual  # type: ignore[attr-defined]
            rev_res = review_pr(
                repo_slug="sovereignworks/demo", pr_number=5, enrolled=enrolled,
                gh=_ReviewGH(), agent=_ReviewAgent(),  # type: ignore[arg-type]
            )
            self.assertTrue(rev_res["ok"] and rev_res["approved"], rev_res)

    def test_ci_timeout_pauses_without_rewriting_code_and_emits_telemetry(self) -> None:
        class _MiniAgile:
            def __init__(self) -> None:
                self.paused: list[str] = []

            def rpc(self, method: str, **kwargs: object) -> object:
                if method == "list_sprints":
                    return [{"id": "sp-1", "status": "active"}]
                if method == "list_sprint_stories":
                    return [{"id": "st-1", "title": "DEMO-01: Feature", "body": "AC", "status": "ready"}]
                if method == "lint_story":
                    return {"ok": True}
                if method == "pause_sprint":
                    self.paused.append(str(kwargs.get("reason") or ""))
                return {"ok": True}

        enrolled = {"owner": "sovereignworks", "external_product_repos": ["demo"]}
        agile = _MiniAgile()
        author_calls = 0

        def _fake_author(*_a: object, **_kw: object) -> dict:
            nonlocal author_calls
            author_calls += 1
            return {"ok": True, "pr_number": 7, "commit_sha": "a" * 40, "review_id": "rev-1", "rounds": 1}

        with (
            mock.patch.object(loop_mod, "author_story", side_effect=_fake_author),
            mock.patch.object(loop_mod, "_wait_for_ci", return_value=(False, "ci_timeout: CI check 'test' timed out")),
        ):
            res = loop_mod.run_active_sprint(
                program_code="DEMO", repo_slug="sovereignworks/demo", mirror_dir="/tmp", push_url="/tmp",
                enrolled=enrolled, agent=object(), agile=agile, gh_builder=mock.MagicMock(),  # type: ignore[arg-type]
                gh_reviewer=mock.MagicMock(), review_app_id=99, max_story_attempts=3, uat_url="http://127.0.0.1:9",
            )
        self.assertFalse(res["ok"])
        self.assertTrue(res["paused"])
        self.assertEqual(res["reason"], "ci_timeout")
        self.assertEqual(author_calls, 1, "CI timeout must NOT re-invoke coding agent to edit good code")
        tel = res["sprint_telemetry"]
        self.assertEqual(tel["escalations_paused"], 1)
        self.assertEqual(tel["model_calls"]["author"], 1)
        self.assertEqual(tel["autonomous_completions"], 0)
        self.assertIn("ci_wait", tel["phase_timings_s"])

    def test_direct_review_does_not_block_unrelated_repos_across_slow_seat(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov-audit-m1-") as td:
            ledger_file = Path(td) / "direct_ledger.json"
            enrolled = {"owner": "sovereignworks", "direct_review_repos": ["repo-a", "repo-b"]}
            gh = _FakeDirectGH({"repo-a": "1" * 40, "repo-b": "2" * 40})
            entered, release = threading.Event(), threading.Event()
            agent = _BlockingDirectAgent(entered, release)

            with ThreadPoolExecutor(max_workers=2) as pool:
                fut_a = pool.submit(
                    review_direct_pr,
                    repo_slug="sovereignworks/repo-a", pr_number=1, enrolled=enrolled, gh=gh, agent=agent,  # type: ignore[arg-type]
                    author_family="google", ledger_path=ledger_file, mirror_root=None,
                )
                self.assertTrue(entered.wait(timeout=5.0), "repo-a should enter review seat")
                # repo-b must complete while repo-a is STILL blocked in its LLM seat!
                res_b = review_direct_pr(
                    repo_slug="sovereignworks/repo-b", pr_number=2, enrolled=enrolled, gh=gh, agent=agent,  # type: ignore[arg-type]
                    author_family="google", ledger_path=ledger_file, mirror_root=None,
                )
                self.assertTrue(res_b["ok"] and res_b["approved"])
                self.assertFalse(fut_a.done(), "repo-b finished while repo-a was still running")
                release.set()
                res_a = fut_a.result(timeout=5.0)
                self.assertTrue(res_a["ok"] and not res_a["approved"])

            saved = json.loads(ledger_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["sovereignworks/repo-a#1"]["rejected_sha"], "1" * 40)

    def test_parse_verdict_json_multi_json_preamble_and_non_blocking_nits(self) -> None:
        # Multi-JSON status preamble AND fenced status block before unfenced verdict must parse cleanly.
        preamble = '{"status": "running tests"}\n{"progress": 100}\n{"verdict": "APPROVE", "summary": "all green", "findings": []}'
        self.assertEqual(parse_verdict_json(preamble)["verdict"], "APPROVE")
        fenced_preamble = '```json\n{"status":"running tests"}\n```\n{"verdict":"APPROVE","summary":"green","findings":[]}'
        fenced_res = parse_verdict_json(fenced_preamble)
        self.assertEqual(fenced_res["verdict"], "APPROVE")
        self.assertTrue(fenced_res["evidence_valid"])

        # Explicit nit severity, Nit: prefix (even with verb 'strip'), or naming-only nit must NOT block.
        nit_payload = json.dumps({
            "verdict": "CHANGES_REQUESTED", "summary": "minor naming",
            "findings": [
                {"severity": "nit", "issue": "Consider renaming x to total", "evidence": "app.py:12"},
                {"issue": "Variable name tmp is unclear", "evidence": "app.py:14"},
                {"issue": "Nit: strip trailing whitespace", "evidence": "app.py:16"},
            ],
        })
        nit_res = parse_verdict_json(nit_payload)
        self.assertEqual(nit_res["grounded_findings"], [])
        self.assertEqual(len(nit_res["nits"]), 3)
        self.assertFalse(nit_res["evidence_valid"])

        # Explicit blocker, blocking=True, and inflected defect verbs MUST remain grounded and blocking!
        bug_payload = json.dumps({
            "verdict": "CHANGES_REQUESTED", "summary": "real bugs",
            "findings": [
                {"severity": "blocker", "issue": "CSV writer strips significant whitespace from quoted values", "evidence": "app.py:19"},
                {"blocking": True, "issue": "CSV reader removes significant whitespace from quoted values", "evidence": "app.py:21"},
                {"issue": "Parser crashes on whitespace formatting edge case", "evidence": "app.py:24"},
            ],
        })
        bug_res = parse_verdict_json(bug_payload)
        self.assertEqual(len(bug_res["grounded_findings"]), 3)
        self.assertTrue(bug_res["evidence_valid"])

    def test_run_active_sprint_emits_autonomous_and_recovered_telemetry(self) -> None:
        class _TwoStoryAgile:
            def __init__(self) -> None:
                self.verified: list[str] = []

            def rpc(self, method: str, **kwargs: object) -> object:
                if method == "list_sprints":
                    return [{"id": "sp-2", "status": "active"}]
                if method == "list_sprint_stories":
                    return [
                        {"id": "st-1", "title": "DEMO-01: First pass", "body": "AC", "status": "ready"},
                        {"id": "st-2", "title": "DEMO-02: Self heal", "body": "AC", "status": "ready"},
                    ]
                if method == "lint_story":
                    return {"ok": True}
                if method == "transition_story" and kwargs.get("new_status") == "verified":
                    self.verified.append(str(kwargs.get("story_id")))
                return {"ok": True}

        enrolled = {"owner": "sovereignworks", "external_product_repos": ["demo"]}
        agile = _TwoStoryAgile()
        rounds_map = {"st-1": 1, "st-2": 2}

        with (
            mock.patch.object(loop_mod, "author_story", side_effect=lambda s, **_kw: {"ok": True, "pr_number": 10, "commit_sha": "b" * 40, "review_id": "r1", "rounds": rounds_map[s["id"]]}),
            mock.patch.object(loop_mod, "_wait_for_ci", return_value=(True, "ci_passed")),
            mock.patch.object(loop_mod, "review_pr", return_value={"ok": True, "approved": True, "author_family": "openai", "seats": [{"family": "anthropic"}, {"family": "xai"}]}),
            mock.patch.object(loop_mod, "ship_pr", return_value={"ok": True, "delivered": True, "merge_sha": "c" * 40, "delivery_id": "del-1"}),
            mock.patch.object(loop_mod, "run_oracle", return_value={"ok": True, "passed": True}),
        ):
            res = loop_mod.run_active_sprint(
                program_code="DEMO", repo_slug="sovereignworks/demo", mirror_dir="/tmp", push_url="/tmp",
                enrolled=enrolled, agent=object(), agile=agile, gh_builder=mock.MagicMock(),  # type: ignore[arg-type]
                gh_reviewer=mock.MagicMock(), review_app_id=99, uat_url="http://127.0.0.1:9",
            )
        self.assertTrue(res["ok"])
        tel = res["sprint_telemetry"]
        self.assertEqual(tel["autonomous_completions"], 2)
        self.assertEqual(tel["auto_recovered_failures"], 1)
        self.assertEqual(tel["escalations_paused"], 0)
        self.assertEqual(tel["neon_interventions"], 0)
        self.assertEqual(tel["human_interventions"], 0)
        self.assertEqual(tel["model_calls"], {"author": 3, "review": 4, "oracle": 2})


if __name__ == "__main__":
    unittest.main()
