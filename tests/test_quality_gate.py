"""Real-boundary tests for SOTA AST quality, anti-golfing, clone, complexipy, and capability-budget gate."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from sov_qa.policy import check_changed_paths, check_size_gate
from sov_qa.quality_gate import (
    check_quality_gate,
    compute_statement_cap,
    load_budget_config,
)


class TestQualityGate(unittest.TestCase):
    def test_budget_files_are_protected_paths(self) -> None:
        for protected in ("sov_budget.toml", "complexipy-snapshot.json"):
            with self.assertRaises(PermissionError):
                check_changed_paths([protected])

    def test_anti_golfing_multi_stmt_blob_and_clone_detection(self) -> None:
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
            # Duplicated 6-statement structural clone across two files with renamed variables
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

    def test_capability_budget_auto_scales_and_no_total_test_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pkg").mkdir()
            (root / "tests").mkdir()
            # 18 statements in src
            (root / "pkg" / "mod.py").write_text(
                "\n".join(f"v_{i} = {i}" for i in range(18)) + "\n", encoding="utf-8"
            )
            # 4 test files x 12 lines each = 48 total test lines (all <= per-file cap 20)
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
                "capabilities = []\n",
                encoding="utf-8",
            )
            rep_fail = check_quality_gate(root)
            self.assertFalse(rep_fail["ok"])
            self.assertEqual(rep_fail["statement_cap"], 10)
            self.assertIn("capability_budget_exceeded", "\n".join(rep_fail["violations"]))

            # Adding 2 capabilities auto-raises cap to 10 + 2*5 = 20; 48 total test lines pass!
            (root / "sov_budget.toml").write_text(
                "schema_version = 1\n"
                'mode = "capability_budget"\n'
                "base_statements = 10\n"
                "per_capability_statements = 5\n"
                "max_file_statements = 50\n"
                "max_func_statements = 30\n"
                "max_test_file_lines = 20\n"
                'capabilities = [{ id = "cap-a" }, { id = "cap-b" }]\n',
                encoding="utf-8",
            )
            cfg = load_budget_config(root)
            self.assertIsNotNone(cfg)
            assert cfg is not None
            self.assertEqual(compute_statement_cap(cfg), 20)
            rep_ok = check_quality_gate(root)
            self.assertTrue(rep_ok["ok"], rep_ok["violations"])
            self.assertEqual(rep_ok["test_lines"], 48)

    def test_product_auto_mode_and_complexipy_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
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
            rep_ast = check_quality_gate(root)
            self.assertTrue(rep_ast["ok"], rep_ast["violations"])
            self.assertIsNone(rep_ast["statement_cap"])

            if shutil.which("complexipy"):
                rep_cx = check_quality_gate(root, run_complexipy=True)
                self.assertFalse(rep_cx["ok"])
                self.assertIn("cognitive_complexity_exceeded", "\n".join(rep_cx["violations"]))


if __name__ == "__main__":
    unittest.main()
