import io
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from sov_qa._red_green_diff import load_repo_behaviour_approvals
from sov_qa.red_green_gate import main, run_red_green_gate


def _cmd():
    return [
        sys.executable, "-W", "error", "-m", "unittest",
        "discover", "-s", "tests", "-t", ".",
    ]


class RedGreenGateRepoApprovalsTests(unittest.TestCase):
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

    def _changed_repo(self, approval_content=None, *, approval_on_base=False):
        base = {
            "app.py": "def value():\n    return 400\n",
            "tests/__init__.py": "",
            "tests/test_app.py": (
                "import unittest\n"
                "from app import value\n\n\n"
                "class TestApp(unittest.TestCase):\n"
                "    def test_value(self):\n"
                "        self.assertEqual(value(), 400)\n"
                "    def test_other(self):\n"
                "        self.assertEqual(1 + 1, 2)\n"
            ),
        }
        head = {
            "app.py": "def value():\n    return 200\n",
            "tests/test_app.py": (
                "import unittest\n"
                "from app import value\n\n\n"
                "class TestApp(unittest.TestCase):\n"
                "    def test_value(self):\n"
                "        self.assertEqual(value(), 200)\n"
                "    def test_other(self):\n"
                "        self.assertEqual(1 + 1, 2)\n"
            ),
            "tests/test_new_value.py": (
                "import unittest\n"
                "from app import value\n\n\n"
                "class NewValueTests(unittest.TestCase):\n"
                "    def test_value_is_200(self):\n"
                "        self.assertEqual(value(), 200)\n"
            ),
        }
        if approval_content is not None:
            approval_tree = base if approval_on_base else head
            approval_tree[".sov-qa/approved-behaviour-changes"] = approval_content
        return self._repo(base, head)

    def _main(self, root, base):
        with io.StringIO() as buffer, redirect_stdout(buffer):
            return main(
                ["--repo", str(root), "--base", base, "--test-cmd", *_cmd()]
            )

    def test_pr_cannot_approve_its_own_behaviour_change(self):
        root, base = self._changed_repo(
            "# comment\n\ntests/test_app.py::TestApp.test_value\n"
        )
        self.assertEqual(load_repo_behaviour_approvals(root, base), ())
        result = run_red_green_gate(root, base, _cmd())
        self.assertFalse(result['ok'])
        self.assertEqual(result['stage'], 'existing_test_behaviour_changed')
        self.assertEqual(result['approved_behaviour_changes'], [])
        self.assertNotEqual(self._main(root, base), 0)

    def test_base_approval_file_approves_listed_behaviour_change_ignoring_comments(self):
        root, base = self._changed_repo(
            "# comment\n\ntests/test_app.py::TestApp.test_value\n",
            approval_on_base=True,
        )
        result = run_red_green_gate(root, base, _cmd())
        self.assertTrue(result["ok"])
        self.assertIn(
            "tests/test_app.py::TestApp.test_value",
            result["approved_behaviour_changes"],
        )
        self.assertEqual(len(result["approved_behaviour_changes"]), 1)
        self.assertEqual(self._main(root, base), 0)

    def test_repo_approval_file_wildcard_rejected(self):
        root, base = self._changed_repo(
            "tests/test_app.py::*\n*\n", approval_on_base=True)
        with self.assertRaises(ValueError) as caught:
            run_red_green_gate(root, base, _cmd())
        self.assertNotEqual(str(caught.exception), "")
        self.assertEqual(self._main(root, base), 2)

    def test_repo_approval_file_symlink_rejected(self):
        root, _base = self._changed_repo()
        external = root.parent / "external-approvals.txt"
        external.write_text(
            "tests/test_app.py::TestApp.test_value\n", encoding="utf-8"
        )
        approval = root / ".sov-qa" / "approved-behaviour-changes"
        approval.parent.mkdir(parents=True, exist_ok=True)
        approval.symlink_to(external)
        self.assertTrue(approval.is_symlink())
        self._git(root, "add", ".")
        self._git(root, "commit", "-qm", "head approval symlink")
        with self.assertRaises(ValueError) as caught:
            run_red_green_gate(root, "HEAD~2", _cmd())
        self.assertIn("invalid_approval_file", str(caught.exception))

    def test_in_repo_symlink_approval_file_rejected(self):
        root, base = self._changed_repo()
        approval = root / ".sov-qa" / "approved-behaviour-changes"
        approval.parent.mkdir(parents=True, exist_ok=True)
        approval.symlink_to("../app.py")
        self.assertTrue(approval.is_symlink())
        self.assertTrue(approval.is_file())
        self.assertEqual(approval.resolve(), (root / "app.py").resolve())
        self.assertTrue(approval.resolve().is_relative_to(root.resolve()))
        self._git(root, "add", ".")
        self._git(root, "commit", "-qm", "in-repo approval symlink")
        with self.assertRaisesRegex(ValueError, "^invalid_approval_file$"):
            load_repo_behaviour_approvals(root, base)

    def test_regular_file_outside_repo_rel_path_rejected(self):
        root, base = self._changed_repo()
        external = root.parent / "external-approvals.txt"
        external.write_text(
            "tests/test_app.py::TestApp.test_value\n", encoding="utf-8"
        )
        self.assertTrue(external.is_file())
        self.assertFalse(external.is_symlink())
        self.assertFalse(external.resolve().is_relative_to(root.resolve()))
        with self.assertRaises((ValueError, RuntimeError)) as caught:
            load_repo_behaviour_approvals(root, base, rel_path="../external-approvals.txt")
        self.assertIsInstance(caught.exception, ValueError)
        self.assertEqual(str(caught.exception), "invalid_approval_file")

    def test_unapproved_change_still_fails_when_other_test_approved_in_repo_file(self):
        root, base = self._changed_repo(
            "tests/test_app.py::TestApp.test_other\n", approval_on_base=True
        )
        result = run_red_green_gate(root, base, _cmd())
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "existing_test_behaviour_changed")
        self.assertEqual(result["base_ref"], base)

    def test_approval_entry_already_on_base_is_accepted(self):
        base = {
            "app.py": "def value():\n    return 400\n",
            "tests/__init__.py": "",
            "tests/test_app.py": (
                "import unittest\n"
                "from app import value\n\n\n"
                "class TestApp(unittest.TestCase):\n"
                "    def test_value(self):\n"
                "        self.assertEqual(value(), 400)\n"
                "    def test_other(self):\n"
                "        self.assertEqual(1 + 1, 2)\n"
            ),
            ".sov-qa/approved-behaviour-changes": (
                "tests/test_app.py::TestApp.test_value\n"
            ),
        }
        head = {
            "app.py": "def value():\n    return 200\n",
            "tests/test_app.py": (
                "import unittest\n"
                "from app import value\n\n\n"
                "class TestApp(unittest.TestCase):\n"
                "    def test_value(self):\n"
                "        self.assertEqual(value(), 200)\n"
                "    def test_other(self):\n"
                "        self.assertEqual(1 + 1, 2)\n"
            ),
            "tests/test_new_value.py": (
                "import unittest\n"
                "from app import value\n\n\n"
                "class NewValueTests(unittest.TestCase):\n"
                "    def test_value_is_200(self):\n"
                "        self.assertEqual(value(), 200)\n"
            ),
        }
        root, base_ref = self._repo(base, head)
        result = run_red_green_gate(root, base_ref, _cmd())
        self.assertTrue(result["ok"])
        self.assertEqual(result["stage"], "red_then_green_verified")
        self.assertEqual(
            load_repo_behaviour_approvals(root, base_ref),
            ("tests/test_app.py::TestApp.test_value",),
        )
        self.assertEqual(
            result["approved_behaviour_changes"],
            ["tests/test_app.py::TestApp.test_value"],
        )


if __name__ == "__main__":
    unittest.main()
