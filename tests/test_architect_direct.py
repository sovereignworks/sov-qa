"""Real-boundary tests for opt-in architect_direct execution mode and decision_brief persistence."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_qa.author import (
    _check_static_product_gates,
    _verify_test_coverage,
    author_story,
)
from sov_qa.quality_gate import (
    extract_decision_brief,
    extract_run_usage,
    split_gate_violations,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _make_product_repos(root: Path) -> tuple[Path, Path, str]:
    remote = root / "remote.git"
    _git(root, "init", "--bare", str(remote))
    work = root / "seed"
    work.mkdir()
    _git(work, "init", "-b", "main")
    _git(work, "config", "user.name", "Test")
    _git(work, "config", "user.email", "test@example.com")
    (work / "sov-program.toml").write_text(
        'schema_version = 1\n[program]\nname = "demo"\nkind = "service"\nruntime = "python"\n'
        '[commands]\ntest = ["python3", "-m", "unittest", "discover", "-s", "tests"]\n',
        encoding="utf-8",
    )
    (work / "sov_budget.toml").write_text(
        'schema_version = 1\nmode = "capability_budget"\nbase_statements = 2\n'
        'per_capability_statements = 0\nmax_file_statements = 2\nmax_func_statements = 2\n'
        'max_cognitive_complexity = 15\nmax_test_file_lines = 500\nmax_test_lines = 5000\n'
        'max_inline_blob_lines = 35\nmin_clone_statements = 12\nforbid_multi_stmt_lines = true\n'
        'capabilities = []\n',
        encoding="utf-8",
    )
    (work / "app").mkdir()
    (work / "app" / "__init__.py").write_text("", encoding="utf-8")
    (work / "app" / "core.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (work / "tests").mkdir()
    (work / "tests" / "test_core.py").write_text(
        "import unittest\nfrom app.core import add\n\n\n"
        "class TestCore(unittest.TestCase):\n    def test_add(self) -> None:\n        self.assertEqual(add(1, 2), 3)\n",
        encoding="utf-8",
    )
    _git(work, "add", ".")
    _git(work, "commit", "-m", "init")
    _git(work, "remote", "add", "origin", str(remote))
    _git(work, "push", "-u", "origin", "main")
    base_sha = _git(work, "rev-parse", "HEAD")
    mirror = root / "mirror.git"
    _git(root, "clone", "--mirror", str(remote), str(mirror))
    return mirror, remote, base_sha


class _FakeAgent:
    def __init__(self, responses: list[dict]) -> None:
        self._responses = list(responses)
        self.payloads: list[dict] = []

    def call_and_wait(self, payload: dict, **_: object) -> dict:
        self.payloads.append(payload)
        return self._responses.pop(0)


class _FakeAgile:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def rpc(self, op: str, **kwargs: object) -> dict:
        self.calls.append((op, dict(kwargs)))
        if op == "request_review":
            return {"id": "rev-1"}
        return {"id": f"{op}-1"}


class _FakeGH:
    token = None

    def __init__(self) -> None:
        self.created_prs: list[dict] = []
        self.labels: list[tuple[int, list[str]]] = []

    def create_pr(self, owner: str, repo: str, **kwargs: object) -> dict:
        self.created_prs.append({"owner": owner, "repo": repo, **kwargs})
        return {"number": 42, "html_url": f"https://github.com/{owner}/{repo}/pull/42"}

    def add_labels(self, owner: str, repo: str, pr_number: int, labels: list[str]) -> None:
        self.labels.append((pr_number, list(labels)))


_VALID_PATCH = (
    "diff --git a/app/core.py b/app/core.py\n"
    "--- a/app/core.py\n"
    "+++ b/app/core.py\n"
    "@@ -1,2 +1,8 @@\n"
    " def add(a: int, b: int) -> int:\n"
    "     return a + b\n"
    "+\n"
    "+\n"
    "+def multiply(a: int, b: int) -> int:\n"
    "+    total = a * b\n"
    "+    adjusted = total + 0\n"
    "+    return adjusted\n"
    "diff --git a/tests/test_core.py b/tests/test_core.py\n"
    "--- a/tests/test_core.py\n"
    "+++ b/tests/test_core.py\n"
    "@@ -1,7 +1,10 @@\n"
    " import unittest\n"
    "-from app.core import add\n"
    "+from app.core import add, multiply\n"
    " \n"
    " \n"
    " class TestCore(unittest.TestCase):\n"
    "     def test_add(self) -> None:\n"
    "         self.assertEqual(add(1, 2), 3)\n"
    "+\n"
    "+    def test_multiply(self) -> None:\n"
    "+        self.assertEqual(multiply(3, 4), 12)\n"
)

_HIGH_COMPLEXITY_PATCH = (
    "diff --git a/app/core.py b/app/core.py\n"
    "--- a/app/core.py\n"
    "+++ b/app/core.py\n"
    "@@ -1,2 +1,18 @@\n"
    " def add(a: int, b: int) -> int:\n"
    "     return a + b\n"
    "+\n"
    "+\n"
    "+def messy(x: int) -> int:\n"
    "+    out = 0\n"
    "+    if x > 0:\n"
    "+        for i in range(x):\n"
    "+            if i % 2 == 0:\n"
    "+                if i % 3 == 0:\n"
    "+                    if i % 5 == 0:\n"
    "+                        out += i\n"
    "+                    elif i % 7 == 0:\n"
    "+                        out -= i\n"
    "+                else:\n"
    "+                    if i > 10:\n"
    "+                        out += 1\n"
    "+    return out\n"
    "diff --git a/tests/test_core.py b/tests/test_core.py\n"
    "--- a/tests/test_core.py\n"
    "+++ b/tests/test_core.py\n"
    "@@ -1,7 +1,10 @@\n"
    " import unittest\n"
    "-from app.core import add\n"
    "+from app.core import add, messy\n"
    " \n"
    " \n"
    " class TestCore(unittest.TestCase):\n"
    "     def test_add(self) -> None:\n"
    "         self.assertEqual(add(1, 2), 3)\n"
    "+\n"
    "+    def test_messy(self) -> None:\n"
    "+        self.assertEqual(messy(1), 0)\n"
)


class TestArchitectDirect(unittest.TestCase):
    def test_split_gate_violations_advisory_vs_hard(self) -> None:
        viols = [
            "file_stmt_cap_exceeded: a.py has 300 stmts",
            "capability_budget_exceeded: 3500 stmts",
            "cognitive_complexity_exceeded: a.py:1 foo 19",
            "format_not_canonical: a.py",
        ]
        blk_auto, adv_auto = split_gate_violations(viols, execution_mode="autonomous_sprint")
        self.assertEqual(blk_auto, viols)
        self.assertEqual(adv_auto, [])

        blk_dir, adv_dir = split_gate_violations(viols, execution_mode="architect_direct")
        self.assertEqual(
            blk_dir,
            ["cognitive_complexity_exceeded: a.py:1 foo 19", "format_not_canonical: a.py"],
        )
        self.assertEqual(len(adv_dir), 2)

    def test_extract_decision_brief_and_usage(self) -> None:
        answer = "Done.\n\nARCHITECT_BRIEF:\n- Intent: Add multiply\n- Constraints: Pure stdlib\n"
        brief = extract_decision_brief(answer)
        self.assertIn("Intent: Add multiply", brief)
        self.assertNotIn("Done.", brief)
        self.assertEqual(extract_decision_brief("Fallback summary"), "Fallback summary")
        usage = extract_run_usage({
            "id": "call-1", "family": "openai", "lane_key": "openai/codex-sub/gpt-6.3-astra",
            "input_tokens": 120, "output_tokens": 40, "cache_read_tokens": None,
        })
        self.assertEqual(usage["call_id"], "call-1")
        self.assertEqual(usage["input_tokens"], 120)
        self.assertNotIn("cache_read_tokens", usage)

    def test_architect_direct_advisory_caps_brief_and_single_local_test(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov-arch-test-") as td:
            root = Path(td)
            mirror, remote, base_sha = _make_product_repos(root)
            enrolled = {"owner": "sovereignworks", "external_product_repos": ("demo",)}
            agent = _FakeAgent([{
                "id": "call-arch-1",
                "state": "done",
                "family": "openai",
                "lane_key": "openai/codex-sub/gpt-6.3-astra",
                "input_tokens": 500,
                "output_tokens": 150,
                "workspace_base_sha": base_sha,
                "workspace_patch": _VALID_PATCH,
                "changed_files": ["app/core.py", "tests/test_core.py"],
                "answer": "Implemented multiply.\n\nARCHITECT_BRIEF:\n- Intent: add multiply\n- Rationale: pure helper\n",
            }])
            agile = _FakeAgile()
            gh = _FakeGH()
            story = {"id": "story-arch-0001", "title": "Add multiply helper", "body": "Implement multiply", "status": "ready"}
            with mock.patch("sov_qa.author.validate_push_target"), mock.patch("sov_qa.author.check_red_green") as rg_mock:
                res = author_story(
                    story,
                    repo_slug="sovereignworks/demo",
                    mirror_dir=mirror,
                    push_url=str(remote),
                    enrolled=enrolled,
                    agent=agent,  # type: ignore[arg-type]
                    agile=agile,  # type: ignore[arg-type]
                    gh=gh,  # type: ignore[arg-type]
                    require_bwrap=False,
                    execution_mode="architect_direct",
                    decision_brief="- Constraints: keep stdlib only",
                )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["execution_mode"], "architect_direct")
            self.assertIn("Intent: add multiply", res["decision_brief"])
            self.assertTrue(res["advisory_warnings"])
            self.assertEqual(res["usage"][0]["input_tokens"], 500)
            rg_mock.assert_not_called()
            self.assertIn("Prior decision brief", agent.payloads[0]["prompt"])
            self.assertIn("ARCHITECT_BRIEF:", agent.payloads[0]["prompt"])
            self.assertIn("Sov-Execution-Mode: architect_direct", gh.created_prs[0]["body"])
            self.assertIn("### Decision Brief", gh.created_prs[0]["body"])
            ev_kinds = [kw.get("kind") for op, kw in agile.calls if op == "record_evidence"]
            self.assertIn("brief", ev_kinds)
            self.assertIn("advisory", ev_kinds)

    def test_architect_direct_still_blocks_high_complexity_and_returns_blocker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov-arch-cpx-") as td:
            root = Path(td)
            mirror, remote, base_sha = _make_product_repos(root)
            enrolled = {"owner": "sovereignworks", "external_product_repos": ("demo",)}
            agent = _FakeAgent([{
                "id": "call-cpx-1",
                "state": "done",
                "family": "openai",
                "workspace_base_sha": base_sha,
                "workspace_patch": _HIGH_COMPLEXITY_PATCH,
                "changed_files": ["app/core.py", "tests/test_core.py"],
                "answer": "Added messy function.",
            }])
            story = {"id": "story-arch-0002", "title": "Add messy", "body": "Messy", "status": "ready"}
            with mock.patch("sov_qa.author.validate_push_target"):
                res = author_story(
                    story,
                    repo_slug="sovereignworks/demo",
                    mirror_dir=mirror,
                    push_url=str(remote),
                    enrolled=enrolled,
                    agent=agent,  # type: ignore[arg-type]
                    max_rounds=1,
                    require_bwrap=False,
                    execution_mode="architect_direct",
                )
            self.assertFalse(res["ok"])
            self.assertEqual(res["last_error"], "size_gate_failed")
            self.assertEqual(res["blocker"]["next_owner"], "architect")
            self.assertTrue(res["blocker"]["preserved_patch_sha"])

    def test_architect_direct_enforces_complexity_15_even_if_budget_higher(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov-arch-cpx50-") as td:
            root = Path(td)
            mirror, _, _ = _make_product_repos(root)
            work = root / "work"
            _git(root, "clone", "-b", "main", str(mirror), str(work))
            (work / "sov_budget.toml").write_text(
                (work / "sov_budget.toml").read_text(encoding="utf-8").replace(
                    "max_cognitive_complexity = 15", "max_cognitive_complexity = 50",
                ),
                encoding="utf-8",
            )
            subprocess.run(["git", "apply", "-"], cwd=str(work), input=_HIGH_COMPLEXITY_PATCH, text=True, check=True)
            ok, err, _ = _check_static_product_gates(
                work, ["app/core.py", "tests/test_core.py"], execution_mode="architect_direct",
            )
            self.assertFalse(ok)
            self.assertIn("cognitive_complexity_exceeded", err)

    def test_verify_test_coverage_rejects_deleted_test_and_allows_rework_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov-arch-cov-") as td:
            root = Path(td)
            mirror, _, base_sha = _make_product_repos(root)
            work = root / "work"
            _git(root, "clone", "-b", "main", str(mirror), str(work))
            _git(work, "config", "user.name", "Test")
            _git(work, "config", "user.email", "test@example.com")
            # 1) Deleting a test file must NEVER satisfy required test coverage.
            (work / "app" / "core.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")
            (work / "tests" / "test_core.py").unlink()
            _git(work, "add", "-A")
            _git(work, "commit", "-m", "delete test")
            del_sha = _git(work, "rev-parse", "HEAD")
            ok_del, err_del, _ = _verify_test_coverage(
                work, ["app/core.py", "tests/test_core.py"], execution_mode="architect_direct",
                main_base_sha=base_sha, commit_sha=del_sha, cfg={"commands": {"test": ["true"]}}, require_bwrap=False,
            )
            self.assertFalse(ok_del)
            self.assertEqual(err_del, "missing_tests_for_code_change")

            # 2) Source-only rework commit on a branch that already changed tests succeeds in both modes.
            _git(work, "reset", "--hard", base_sha)
            subprocess.run(["git", "apply", "-"], cwd=str(work), input=_VALID_PATCH, text=True, check=True)
            _git(work, "add", "-A")
            _git(work, "commit", "-m", "round 1 with tests")
            (work / "app" / "core.py").write_text(
                (work / "app" / "core.py").read_text(encoding="utf-8").replace("adjusted = total + 0", "adjusted = total"),
                encoding="utf-8",
            )
            _git(work, "add", "app/core.py")
            _git(work, "commit", "-m", "round 2 source-only rework")
            rework_sha = _git(work, "rev-parse", "HEAD")
            cfg = {"commands": {"test": ["python3", "-m", "unittest", "discover", "-s", "tests"]}}
            ok_dir, _, _ = _verify_test_coverage(
                work, ["app/core.py"], execution_mode="architect_direct",
                main_base_sha=base_sha, commit_sha=rework_sha, cfg=cfg, require_bwrap=False,
            )
            self.assertTrue(ok_dir)
            ok_auto, _, _ = _verify_test_coverage(
                work, ["app/core.py"], execution_mode="autonomous_sprint",
                main_base_sha=base_sha, commit_sha=rework_sha, cfg=cfg, require_bwrap=False,
            )
            self.assertTrue(ok_auto)

    def test_invalid_execution_mode_raises(self) -> None:
        with self.assertRaises(ValueError):
            author_story(
                {"id": "s1", "title": "t"},
                repo_slug="sovereignworks/demo",
                mirror_dir=".",
                push_url="https://github.com/sovereignworks/demo.git",
                enrolled={},
                agent=_FakeAgent([]),  # type: ignore[arg-type]
                execution_mode="unsafe_mode",
            )


if __name__ == "__main__":
    unittest.main()
