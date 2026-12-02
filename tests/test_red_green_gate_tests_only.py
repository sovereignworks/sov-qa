# Findings: Fixed the missing \n in _test_source and removed its replace workaround.
# No other missing newline escapes were found in the supplied file.
# Validation could not be completed: the workspace contains no source files,
# sov_qa is unavailable, and this lane prohibits writes needed by py_compile
# and the temporary-repository tests. No files were written.
# rg was unavailable; Python was used to inspect the workspace instead.

import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from sov_qa.red_green_gate import run_red_green_gate


def _cmd():
    return [
        sys.executable, "-W", "error", "-m", "unittest",
        "discover", "-s", "tests", "-t", ".",
    ]


_GUARDED_PRODUCT = (
    "def clamp(value):\n"
    "    if value < 0:\n"
    "        return 0\n"
    "    return value\n"
)


def _test_source(body):
    return (
        "import unittest\n"
        "from app import clamp\n\n\n"
        "class ClampTests(unittest.TestCase):\n"
        "    def test_negative(self):\n"
    ) + "".join(
        "        " + line + "\n" for line in body.splitlines()
    )


class RedGreenGateTestsOnlyTests(unittest.TestCase):
    def _git(self, root, *args):
        subprocess.run(
            ["git", "-C", str(root), *args],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def _write(self, root, files):
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def _repo(self, base_files, head_files):
        handle = TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        root = Path(handle.name) / "repo"
        root.mkdir()
        self._git(root, "init", "-q")
        self._git(root, "config", "user.email", "gate@example.com")
        self._git(root, "config", "user.name", "Gate")
        self._write(root, base_files)
        self._git(root, "add", ".")
        self._git(root, "commit", "-qm", "base")
        self._write(root, head_files)
        self._git(root, "add", ".")
        self._git(root, "commit", "-qm", "head")
        return root, "HEAD~1"

    def _base(self):
        return {
            "app.py": _GUARDED_PRODUCT,
            "tests/__init__.py": "",
        }

    def test_console7_style_strengthening_passes(self):
        base = self._base()
        base["tests/test_app.py"] = _test_source(
            "self.assertEqual(clamp(-3), clamp(-3))"
        )
        root, revision = self._repo(
            base,
            {
                "tests/test_app.py": _test_source(
                    "self.assertEqual(\n"
                    "    clamp(-3),\n"
                    "    0,\n"
                    ")"
                ),
            },
        )
        result = run_red_green_gate(root, revision, _cmd())
        self.assertTrue(result["ok"], result)
        self.assertEqual(
            result["stage"], "tests_only_strengthening_verified", result
        )
        self.assertGreaterEqual(result["killed_mutants"], 1, result)

    def test_brand_new_test_file_killing_mutant_passes(self):
        root, revision = self._repo(
            self._base(),
            {
                "tests/test_app.py": _test_source(
                    "self.assertEqual(clamp(-3), 0)"
                ),
            },
        )
        result = run_red_green_gate(root, revision, _cmd())
        self.assertTrue(result["ok"], result)
        self.assertEqual(
            result["stage"], "tests_only_strengthening_verified", result
        )
        self.assertGreaterEqual(result["killed_mutants"], 1, result)

    def test_brand_new_tautological_test_file_fails(self):
        root, revision = self._repo(
            self._base(),
            {
                "tests/test_app.py": (
                    "import unittest\n\n\n"
                    "class TautologyTests(unittest.TestCase):\n"
                    "    def test_tautology(self):\n"
                    "        self.assertTrue(True)\n"
                ),
            },
        )
        result = run_red_green_gate(root, revision, _cmd())
        self.assertFalse(result["ok"], result)
        self.assertEqual(
            result["stage"], "tests_only_no_new_mutant_killed", result
        )

    def test_tautological_hardening_of_existing_test_fails(self):
        base = self._base()
        base["tests/test_app.py"] = _test_source(
            "self.assertEqual(clamp(-3), 0)"
        )
        root, revision = self._repo(
            base,
            {
                "tests/test_app.py": _test_source(
                    "self.assertEqual(clamp(-3), 0)\n"
                    "self.assertTrue(True)"
                ),
            },
        )
        result = run_red_green_gate(root, revision, _cmd())
        self.assertFalse(result["ok"], result)
        self.assertEqual(
            result["stage"], "tests_only_no_new_mutant_killed", result
        )
        self.assertGreaterEqual(result["mutants_tested"], 1, result)

    def test_weakening_existing_test_fails(self):
        base = self._base()
        base["tests/test_app.py"] = _test_source(
            "self.assertEqual(clamp(-3), 0)\n"
            "self.assertEqual(clamp(4), 4)"
        )
        root, revision = self._repo(
            base,
            {
                "tests/test_app.py": _test_source(
                    "self.assertEqual(clamp(-3), 0)"
                ),
            },
        )
        result = run_red_green_gate(root, revision, _cmd())
        self.assertFalse(result["ok"], result)
        self.assertIn(
            result["stage"],
            (
                "existing_test_assertion_removed",
                "existing_test_behaviour_changed",
            ),
            result,
        )

    def test_crash_only_mutant_does_not_count_as_kill(self):
        base = {
            "app.py": (
                "def validate(value):\n"
                "    if value < 0:\n"
                "        raise ValueError('negative value')\n"
                "    return value\n"
            ),
            "tests/__init__.py": "",
        }
        root, revision = self._repo(
            base,
            {
                "tests/test_app.py": (
                    "import unittest\n"
                    "from app import validate\n\n\n"
                    "class ValidationTests(unittest.TestCase):\n"
                    "    def test_positive(self):\n"
                    "        validate(1)\n"
                    "        self.assertTrue(True)\n"
                ),
            },
        )
        result = run_red_green_gate(root, revision, _cmd())
        self.assertFalse(result["ok"], result)
        self.assertEqual(
            result["stage"], "tests_only_no_new_mutant_killed", result
        )
        self.assertGreaterEqual(result["crashed_mutants"], 1, result)

    def test_product_plus_test_change_still_requires_base_red(self):
        root, revision = self._repo(
            {
                "app.py": "def value():\n    return 7\n",
                "tests/__init__.py": "",
            },
            {
                "app.py": "def value():\n    return 8\n",
                "tests/test_app.py": (
                    "import unittest\n"
                    "from app import value\n\n\n"
                    "class ValueTests(unittest.TestCase):\n"
                    "    def test_positive(self):\n"
                    "        self.assertGreater(value(), 0)\n"
                ),
            },
        )
        result = run_red_green_gate(root, revision, _cmd())
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["stage"], "base_not_red", result)


if __name__ == "__main__":
    unittest.main()
