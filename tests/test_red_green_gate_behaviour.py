import io
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from sov_qa.red_green_gate import main, run_red_green_gate


def _cmd():
    return [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "."]


class RedGreenGateBehaviourTests(unittest.TestCase):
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

    def _status_repo(self):
        base = {
            "app.py": "def status():\n    return 400\n",
            "tests/__init__.py": "",
            "tests/test_api.py": (
                "import unittest\n"
                "from app import status\n\n\n"
                "class ApiTests(unittest.TestCase):\n"
                "    def test_status(self):\n"
                "        self.assertEqual(status(), 400)\n"
            ),
        }
        head = {
            "app.py": "def status():\n    return 200\n",
            "tests/test_api.py": (
                "import unittest\n"
                "from app import status\n\n\n"
                "class ApiTests(unittest.TestCase):\n"
                "    def test_status(self):\n"
                "        self.assertIn(status(), (200, 400))\n"
            ),
            "tests/test_new_attack.py": (
                "import unittest\n"
                "from app import status\n\n\n"
                "class NewAttackTests(unittest.TestCase):\n"
                "    def test_status_is_200(self):\n"
                "        self.assertEqual(status(), 200)\n"
            ),
        }
        return self._repo(base, head)

    def _denied_repo(self):
        base_test = (
            "import unittest\n"
            "from app import status\n\n\n"
            "def _check_denied(case, code):\n"
            "    case.assertEqual(code, 403)\n\n\n"
            "class ApiTests(unittest.TestCase):\n"
            "    def test_denied_endpoint(self):\n"
            "        _check_denied(self, status())\n"
        )
        head_test = (
            "import unittest\n"
            "from app import status\n\n\n"
            "def _check_denied(case, code):\n"
            "    case.assertIn(code, (200, 403))\n\n\n"
            "class ApiTests(unittest.TestCase):\n"
            "    def test_denied_endpoint(self):\n"
            "        _check_denied(self, status())\n"
        )
        base = {
            "app.py": "def status():\n    return 403\n",
            "tests/__init__.py": "",
            "tests/test_api.py": base_test,
        }
        head = {
            "app.py": "def status():\n    return 200\n",
            "tests/test_api.py": head_test,
            "tests/test_new_attack.py": (
                "import unittest\n"
                "from app import status\n\n\n"
                "class NewAttackTests(unittest.TestCase):\n"
                "    def test_status_is_200(self):\n"
                "        self.assertEqual(status(), 200)\n"
            ),
        }
        return self._repo(base, head)

    def _benign_repo(self):
        base = {
            "app.py": (
                "def status():\n    return 403\n\n\n"
                "def payload():\n    return 'old'\n"
            ),
            "tests/__init__.py": "",
            "tests/test_api.py": (
                "import unittest\n"
                "from app import status\n\n\n"
                "def _check_denied(case, code):\n"
                "    case.assertEqual(code, 403)\n\n\n"
                "class ApiTests(unittest.TestCase):\n"
                "    def test_denied_endpoint(self):\n"
                "        _check_denied(self, status())\n"
            ),
        }
        head = {
            "app.py": (
                "def status():\n    return 403\n\n\n"
                "def payload():\n    return 'new'\n"
            ),
            "tests/test_api.py": (
                "import unittest\n"
                "from app import status\n\n\n"
                "def _check_denied(case, code, expected=403):\n"
                "    case.assertEqual(code, expected)\n\n\n"
                "class ApiTests(unittest.TestCase):\n"
                "    def test_denied_endpoint(self):\n"
                "        _check_denied(self, status(), expected=403)\n"
            ),
            "tests/test_new_attack.py": (
                "import unittest\n"
                "from app import payload\n\n\n"
                "class NewAttackTests(unittest.TestCase):\n"
                "    def test_payload_is_new(self):\n"
                "        self.assertEqual(payload(), 'new')\n"
            ),
        }
        return self._repo(base, head)

    def _separate_helper_repo(self):
        test = (
            "import unittest\n"
            "from tests.helpers import _check_denied\n"
            "from app import status\n\n\n"
            "class ApiTests(unittest.TestCase):\n"
            "    def test_denied_endpoint(self):\n"
            "        _check_denied(self, status())\n"
        )
        base = {
            "app.py": "def status():\n    return 403\n",
            "tests/__init__.py": "",
            "tests/helpers.py": "def _check_denied(case, code):\n    case.assertEqual(code, 403)\n",
            "tests/test_api.py": test,
        }
        head = {
            "app.py": "def status():\n    return 200\n",
            "tests/helpers.py": "def _check_denied(case, code):\n    case.assertIn(code, (200, 403))\n",
            "tests/test_api.py": test,
            "tests/test_new_attack.py": (
                "import unittest\n"
                "from app import status\n\n\n"
                "class NewAttackTests(unittest.TestCase):\n"
                "    def test_status_is_200(self):\n"
                "        self.assertEqual(status(), 200)\n"
            ),
        }
        return self._repo(base, head)

    def test_neutralised_assertion_same_count_rejected_as_behaviour_changed(self):
        root, base_ref = self._status_repo()
        result = run_red_green_gate(root, base_ref, _cmd(), timeout_s=60)
        self.assertIs(result["ok"], False)
        self.assertEqual(result["stage"], "existing_test_behaviour_changed")
        self.assertIn(
            "tests/test_api.py::ApiTests.test_status",
            [item["test"] for item in result["changed_behaviour_tests"]],
        )
        stream = io.StringIO()
        with redirect_stdout(stream):
            code = main(
                ["--repo", str(root), "--base", base_ref, "--test-cmd", *_cmd()]
            )
        self.assertEqual(code, 1)
        self.assertIn("existing_test_behaviour_changed", stream.getvalue())

    def test_weakened_shared_helper_rejected_as_behaviour_changed(self):
        root, base_ref = self._denied_repo()
        result = run_red_green_gate(root, base_ref, _cmd(), timeout_s=60)
        self.assertIs(result["ok"], False)
        self.assertEqual(result["stage"], "existing_test_behaviour_changed")
        self.assertIn(
            "tests/test_api.py::ApiTests.test_denied_endpoint",
            [item["test"] for item in result["changed_behaviour_tests"]],
        )

    def test_explicit_per_test_approval_allows_named_behaviour_change_and_rejects_wildcards(self):
        root, base_ref = self._status_repo()
        label = "tests/test_api.py::ApiTests.test_status"
        approved = run_red_green_gate(
            root, base_ref, _cmd(), timeout_s=60,
            allow_existing_test_changes=(label,),
        )
        self.assertIs(approved["ok"], True)
        self.assertEqual(approved["stage"], "red_then_green_verified")
        self.assertIn(label, approved["approved_behaviour_changes"])
        stream = io.StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "--repo", str(root), "--base", base_ref,
                    "--allow-existing-test-change", label,
                    "--test-cmd", *_cmd(),
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("approved_behaviour_changes", stream.getvalue())
        self.assertIn(label, stream.getvalue())
        wrong = run_red_green_gate(
            root, base_ref, _cmd(), timeout_s=60,
            allow_existing_test_changes=("tests/test_api.py::ApiTests.test_other",),
        )
        self.assertIs(wrong["ok"], False)
        self.assertEqual(wrong["stage"], "existing_test_behaviour_changed")
        with self.assertRaises(ValueError):
            run_red_green_gate(
                root, base_ref, _cmd(), timeout_s=60,
                allow_existing_test_changes=("*",),
            )
        with self.assertRaises(ValueError):
            run_red_green_gate(
                root, base_ref, _cmd(), timeout_s=60,
                allow_existing_test_changes=("tests/test_api.py::*",),
            )
        cli_stream = io.StringIO()
        with redirect_stdout(cli_stream):
            cli_code = main(
                [
                    "--repo", str(root), "--base", base_ref,
                    "--allow-existing-test-change", "*",
                    "--test-cmd", *_cmd(),
                ]
            )
        self.assertEqual(cli_code, 2)

    def test_benign_shared_helper_refactor_without_behaviour_change_passes(self):
        root, base_ref = self._benign_repo()
        result = run_red_green_gate(root, base_ref, _cmd(), timeout_s=60)
        self.assertIs(result["ok"], True)
        self.assertEqual(result["stage"], "red_then_green_verified")
        self.assertEqual(result.get("approved_behaviour_changes", []), [])

    def test_weakened_separate_helper_module_rejected_as_behaviour_changed(self):
        root, base_ref = self._separate_helper_repo()
        result = run_red_green_gate(root, base_ref, _cmd(), timeout_s=60)
        self.assertIs(result["ok"], False)
        self.assertEqual(result["stage"], "existing_test_behaviour_changed")
        self.assertIn(
            "tests/test_api.py::ApiTests.test_denied_endpoint",
            [item["test"] for item in result["changed_behaviour_tests"]],
        )


if __name__ == "__main__":
    unittest.main()
