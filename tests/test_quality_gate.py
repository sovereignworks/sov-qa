"""Real-boundary tests for SOTA AST quality, anti-golfing, clone, complexipy, and capability-budget gate."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_qa.policy import check_changed_paths, check_size_gate
from sov_qa.quality_gate import (
    _run_subprocess_gate,
    check_quality_gate,
    compute_statement_cap,
    load_budget_config,
)


class TestQualityGate(unittest.TestCase):
    def test_budget_files_are_protected_paths(self) -> None:
        for protected in (
            "sov_budget.toml",
            "complexipy-snapshot.json",
            "complexipy.toml",
            ".complexipy.toml",
        ):
            with self.assertRaises(PermissionError):
                check_changed_paths([protected])

    def test_source_named_test_and_nested_build_dirs_are_counted_as_source(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sov_budget.toml").write_text(
                "schema_version = 1\n"
                'mode = "capability_budget"\n'
                "base_statements = 100\n"
                "per_capability_statements = 50\n"
                "max_file_statements = 100\n"
                "max_func_statements = 50\n"
                "forbid_multi_stmt_lines = true\n"
                'capabilities = [{ id = "core" }]\n',
                encoding="utf-8",
            )
            (root / "sov_qa").mkdir()
            (root / "sov_qa" / "test_gate.py").write_text(
                "def gate(x):\n    if x: return 1\n", encoding="utf-8"
            )
            (root / "sov_qa" / "build").mkdir()
            (root / "sov_qa" / "build" / "sneaky.py").write_text("a = 1; b = 2\n", encoding="utf-8")
            (root / "assets").mkdir()
            (root / "assets" / "hidden.txt").write_text("x = 1\n", encoding="utf-8")
            (root / "sov_qa" / "impl.py").symlink_to(root / "assets" / "hidden.txt")
            rep = check_quality_gate(root)
            self.assertFalse(rep["ok"])
            joined = "\n".join(rep["violations"])
            self.assertIn("multi_stmt_line_forbidden: sov_qa/test_gate.py", joined)
            self.assertIn("multi_stmt_line_forbidden: sov_qa/build/sneaky.py", joined)
            self.assertIn("symlinked_source_forbidden: sov_qa/impl.py", joined)
            self.assertGreater(rep["src_statements"], 0)
            self.assertEqual(rep["test_lines"], 0)

    def test_anti_golfing_multi_stmt_blob_clone_and_unparsable_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sov_budget.toml").write_text(
                "schema_version = 1\n"
                'mode = "capability_budget"\n'
                "base_statements = 200\n"
                "per_capability_statements = 100\n"
                "max_file_statements = 200\n"
                "max_func_statements = 50\n"
                "max_inline_blob_lines = 5\n"
                "min_clone_statements = 6\n"
                "forbid_multi_stmt_lines = true\n"
                'capabilities = [{ id = "core" }]\n',
                encoding="utf-8",
            )
            (root / "pkg").mkdir()
            (root / "pkg" / "golf.py").write_text(
                '"""Module docstring\nline2\nline3\nline4\nline5\nline6\n"""\n'
                "def g(x: int) -> int:\n"
                "    if x > 0: return x\n"
                "    a = 1; b = 2\n"
                '    blob = "l1\\nl2\\nl3\\nl4\\nl5\\nl6"\n'
                "    return a + b + len(blob)\n",
                encoding="utf-8",
            )
            (root / "pkg" / "broken.py").write_text("def oops(:\n", encoding="utf-8")
            body_a = (
                "def alpha(items):\n"
                "    acc = 0\n"
                "    for x in items:\n"
                "        if x > 0:\n"
                "            acc += x\n"
                "    total = acc * 2\n"
                "    label = str(total)\n"
                "    out = {'v': label}\n"
                "    return out"
            )
            body_b = body_a.replace("alpha", "beta").replace("items", "vals").replace("acc", "s")
            (root / "pkg" / "a.py").write_text(body_a + "\n", encoding="utf-8")
            (root / "pkg" / "b.py").write_text(body_b + "\n", encoding="utf-8")

            rep = check_size_gate(root)
            self.assertFalse(rep["ok"])
            joined = "\n".join(rep["violations"])
            self.assertIn("multi_stmt_line_forbidden: pkg/golf.py", joined)
            self.assertIn("inline_blob_exceeded: pkg/golf.py", joined)
            self.assertIn("ast_clone_detected:", joined)
            self.assertIn("unparsable_source: pkg/broken.py", joined)

    def test_capability_budget_auto_scales_and_rejects_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pkg").mkdir()
            (root / "tests").mkdir()
            (root / "pkg" / "mod.py").write_text(
                "\n".join(f"v_{i} = {i}" for i in range(18)) + "\n", encoding="utf-8"
            )
            for idx in range(4):
                (root / "tests" / f"test_part_{idx}.py").write_text(
                    "\n".join(f"x_{i} = {i}" for i in range(12)) + "\n", encoding="utf-8"
                )

            (root / "sov_budget.toml").write_text(
                "schema_version = 1\n"
                'mode = "capability_budget"\n'
                "base_statements = 10\n"
                "per_capability_statements = 5\n"
                "max_file_statements = 50\n"
                "max_func_statements = 30\n"
                "max_test_file_lines = 20\n"
                "max_test_lines = 100\n"
                'capabilities = [{ id = "dup" }, { id = "dup" }]\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_budget_config(root)

            (root / "sov_budget.toml").write_text(
                "schema_version = 1\n"
                'mode = "capability_budget"\n'
                "base_statements = 10\n"
                "per_capability_statements = 5\n"
                "max_file_statements = 50\n"
                "max_func_statements = 30\n"
                "max_test_file_lines = 20\n"
                "max_test_lines = 100\n"
                "capabilities = []\n",
                encoding="utf-8",
            )
            rep_adv = check_quality_gate(root)
            self.assertTrue(rep_adv["ok"], rep_adv["violations"])
            self.assertEqual(rep_adv["statement_cap"], 10)
            self.assertIn("capability_budget_exceeded", "\n".join(rep_adv["advisory_warnings"]))

            (root / "sov_budget.toml").write_text(
                "schema_version = 1\n"
                'mode = "capability_budget"\n'
                "base_statements = 10\n"
                "per_capability_statements = 5\n"
                "max_file_statements = 50\n"
                "max_func_statements = 30\n"
                "max_test_file_lines = 20\n"
                "max_test_lines = 100\n"
                'capabilities = [{ id = "cap-a" }, { id = "cap-b" }]\n',
                encoding="utf-8",
            )
            cfg = load_budget_config(root)
            assert cfg is not None
            self.assertEqual(compute_statement_cap(cfg), 20)
            rep_ok = check_quality_gate(root)
            self.assertTrue(rep_ok["ok"], rep_ok["violations"])
            self.assertEqual(rep_ok["test_lines"], 48)

    def test_subprocess_fail_closed_and_unsafe_targets_and_complexipy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Non-zero exit with empty output MUST fail closed
            silent_fail = subprocess.CompletedProcess(
                ["fake"], returncode=137, stdout="", stderr=""
            )
            with mock.patch("sov_qa.quality_gate.subprocess.run", return_value=silent_fail):
                errs = _run_subprocess_gate(["fake"], root, "cognitive_complexity_exceeded")
            self.assertEqual(errs, ["cognitive_complexity_exceeded: exited_nonzero_code_137"])

            (root / "sov_budget.toml").write_text(
                "schema_version = 1\n"
                'mode = "product_auto"\n'
                "max_file_statements = 100\n"
                "max_func_statements = 60\n"
                "max_cognitive_complexity = 5\n",
                encoding="utf-8",
            )
            (root / "app").mkdir()
            (root / "app" / "nested.py").write_text(
                "def spaghetti(a, b, c, d):\n"
                "    total = 0\n"
                "    for x in a:\n"
                "        if x > 0:\n"
                "            for y in b:\n"
                "                if y > 0:\n"
                "                    if c and d:\n"
                "                        total += x + y\n"
                "    return total\n",
                encoding="utf-8",
            )
            rep_ast = check_quality_gate(root, changed_files=["app/nested.py"])
            self.assertTrue(rep_ast["ok"], rep_ast["violations"])
            self.assertIsNone(rep_ast["statement_cap"])

            bad_targets = check_quality_gate(root, changed_files=["--help.py", "../escape.py"])
            self.assertFalse(bad_targets["ok"])
            self.assertIn("unsafe_target_path: --help.py", "\n".join(bad_targets["violations"]))
            self.assertIn("unsafe_target_path: ../escape.py", "\n".join(bad_targets["violations"]))

            if not shutil.which("complexipy"):
                self.skipTest("complexipy not installed")
            rep_cx = check_quality_gate(root, run_complexipy=True)
            self.assertFalse(rep_cx["ok"])
            self.assertIn("cognitive_complexity_exceeded", "\n".join(rep_cx["violations"]))


if __name__ == "__main__":
    unittest.main()
