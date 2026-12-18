"""Tests verifying aggregate test_cap_exceeded is advisory while real violations remain blocking."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sov_qa.quality_gate import check_quality_gate


def _write_fixture(root: Path, *, max_test_lines: int, test_body_lines: int, bad_src: bool = False) -> None:
    (root / "sov_budget.toml").write_text(
        f'schema_version = 1\nmode = "capability_budget"\n'
        f'max_test_lines = {max_test_lines}\n',
        encoding="utf-8",
    )
    (root / "pkg").mkdir(parents=True, exist_ok=True)
    src_text = "x = 1; y = 2\n" if bad_src else "def add(a: int, b: int) -> int:\n    return a + b\n"
    (root / "pkg" / "mod.py").write_text(src_text, encoding="utf-8")
    (root / "tests").mkdir(parents=True, exist_ok=True)
    lines = ["import unittest", "class T(unittest.TestCase):", "    def test_x(self):"]
    while len(lines) < test_body_lines:
        lines.append(f"        self.assertEqual({len(lines)}, {len(lines)})")
    (root / "tests" / "test_mod.py").write_text("\n".join(lines[:test_body_lines]) + "\n", encoding="utf-8")


class TestAdvisoryAggregateTestCap(unittest.TestCase):
    def test_exact_limit_has_no_warning_or_violation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_fixture(root, max_test_lines=20, test_body_lines=20)
            rep = check_quality_gate(root, run_complexipy=False)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["test_lines"], 20)
            self.assertEqual(rep["violations"], [])
            self.assertFalse(any(w.startswith("test_cap_exceeded:") for w in rep["advisory_warnings"]))

    def test_plus_twelve_over_limit_is_advisory_and_measured(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_fixture(root, max_test_lines=20, test_body_lines=32)
            rep = check_quality_gate(root, run_complexipy=False)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["test_lines"], 32)
            self.assertEqual(rep["violations"], [])
            self.assertIn("test_cap_exceeded: 32 lines (limit 20)", rep["advisory_warnings"])

    def test_cofailure_with_real_violation_still_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_fixture(root, max_test_lines=20, test_body_lines=32, bad_src=True)
            rep = check_quality_gate(root, run_complexipy=False)
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["test_lines"], 32)
            self.assertIn("test_cap_exceeded: 32 lines (limit 20)", rep["advisory_warnings"])
            self.assertTrue(any("multi_stmt" in v for v in rep["violations"]), rep["violations"])


if __name__ == "__main__":
    unittest.main()
