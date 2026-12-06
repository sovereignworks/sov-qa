import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sov_qa.red_green_gate import run_red_green_gate

TEST_CMD = [sys.executable, "-W", "error", "-m", "unittest", "discover", "-s", "tests", "-v"]


def _git_env():
    env = dict(os.environ)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def _git(repo, *args):
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=_git_env(),
        check=True,
        capture_output=True,
        text=True,
    )


def _write_files(repo, files):
    for relative, content in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _commit(repo, message):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _run_scenario(base_files, head_files):
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        _git(repo, "init", "-q")
        _git(repo, "config", "user.email", "gate@example.com")
        _git(repo, "config", "user.name", "Gate Test")
        _git(repo, "config", "commit.gpgsign", "false")
        _write_files(repo, base_files)
        base_sha = _commit(repo, "base")
        _write_files(repo, head_files)
        _commit(repo, "head")
        return run_red_green_gate(repo, base_sha, TEST_CMD)


def _field(result, name):
    if isinstance(result, dict):
        return result[name]
    return getattr(result, name)


def _stage(result):
    stage = _field(result, "stage")
    return str(getattr(stage, "value", stage))


def _verified(result):
    return [str(entry) for entry in _field(result, "verified_red_tests")]


def _type_error_gate():
    base = {
        "app.py": (
            "class LaneSpec:\n"
            "    def __init__(self, name):\n"
            "        self.name = name\n"
        ),
        "tests/test_existing.py": (
            "import unittest\n"
            "from app import LaneSpec\n"
            "class TestExisting(unittest.TestCase):\n"
            "    def test_name(self):\n"
            "        self.assertEqual(LaneSpec('a').name, 'a')\n"
        ),
    }
    head = {
        "app.py": (
            "class LaneSpec:\n"
            "    def __init__(self, name, explicit_only=False):\n"
            "        self.name = name\n"
            "        self.explicit_only = explicit_only\n"
        ),
        "tests/test_lane.py": (
            "import unittest\n"
            "from app import LaneSpec\n"
            "class TestLaneSpec(unittest.TestCase):\n"
            "    def setUp(self):\n"
            "        self.spec = LaneSpec('local', explicit_only=True)\n"
            "    def test_explicit_only_flag(self):\n"
            "        self.assertIs(self.spec.explicit_only, True)\n"
        ),
    }
    return _run_scenario(base, head)


def _attribute_error_gate():
    base = {
        "app.py": "class Router:\n    pass\n",
        "tests/test_existing.py": (
            "import unittest\n"
            "from app import Router\n"
            "class TestExisting(unittest.TestCase):\n"
            "    def test_router_type(self):\n"
            "        self.assertEqual(Router.__name__, 'Router')\n"
        ),
    }
    head = {
        "app.py": (
            "class Router:\n"
            "    def route_explicit(self):\n"
            "        return 'ok'\n"
        ),
        "tests/test_router.py": (
            "import unittest\n"
            "from app import Router\n"
            "class TestRouter(unittest.TestCase):\n"
            "    def test_route_explicit(self):\n"
            "        self.assertEqual(Router().route_explicit(), 'ok')\n"
        ),
    }
    return _run_scenario(base, head)


class TestRedGreenGateMissingApiErrors(unittest.TestCase):
    def test_setup_type_error_and_attribute_error_for_new_api_count_as_red(self):
        result = _type_error_gate()
        self.assertTrue(_field(result, "ok"))
        self.assertEqual(_stage(result), "red_then_green_verified")
        self.assertTrue(
            any("test_explicit_only_flag" in entry for entry in _verified(result))
        )

        result = _attribute_error_gate()
        self.assertTrue(_field(result, "ok"))
        self.assertEqual(_stage(result), "red_then_green_verified")
        self.assertTrue(
            any("test_route_explicit" in entry for entry in _verified(result))
        )

    def test_import_error_module_not_found_and_name_error_for_new_api_count_as_red(self):
        base = {
            "app.py": "def old():\n    return 1\n",
            "tests/test_existing.py": (
                "import unittest\n"
                "from app import old\n"
                "class TestExisting(unittest.TestCase):\n"
                "    def test_old(self):\n"
                "        self.assertEqual(old(), 1)\n"
            ),
        }
        head = {
            "app.py": "def old():\n    return 1\ndef new_symbol():\n    return 2\n",
            "tests/test_new_symbol.py": (
                "import unittest\n"
                "from app import new_symbol\n"
                "class TestNewSymbol(unittest.TestCase):\n"
                "    def test_new_symbol(self):\n"
                "        self.assertEqual(new_symbol(), 2)\n"
            ),
        }
        result = _run_scenario(base, head)
        self.assertTrue(_field(result, "ok"))
        self.assertEqual(_stage(result), "red_then_green_verified")

        head = {
            "feature_mod.py": "def compute():\n    return 42\n",
            "tests/test_feature.py": (
                "import unittest\n"
                "import feature_mod\n"
                "class TestFeature(unittest.TestCase):\n"
                "    def test_compute(self):\n"
                "        self.assertEqual(feature_mod.compute(), 42)\n"
            ),
        }
        result = _run_scenario(base, head)
        self.assertTrue(_field(result, "ok"))
        self.assertEqual(_stage(result), "red_then_green_verified")

        base = {
            "app.py": "EXISTING = 1\n",
            "tests/test_existing.py": (
                "import unittest\n"
                "import app\n"
                "class TestExisting(unittest.TestCase):\n"
                "    def test_existing(self):\n"
                "        self.assertEqual(app.EXISTING, 1)\n"
            ),
        }
        head = {
            "app.py": "EXISTING = 1\nNEW_FLAG = True\n",
            "tests/test_flag.py": (
                "import unittest\n"
                "from app import *\n"
                "class TestFlag(unittest.TestCase):\n"
                "    def test_new_flag(self):\n"
                "        self.assertIs(NEW_FLAG, True)\n"
            ),
        }
        result = _run_scenario(base, head)
        self.assertTrue(_field(result, "ok"))
        self.assertEqual(_stage(result), "red_then_green_verified")

    def test_skips_and_non_api_exceptions_on_base_still_block_while_type_error_passes(self):
        result = _type_error_gate()
        self.assertTrue(_field(result, "ok"))
        self.assertEqual(_stage(result), "red_then_green_verified")

        ready_base = {
            "app.py": "READY = False\n",
            "tests/test_existing.py": (
                "import unittest\n"
                "import app\n"
                "class TestExisting(unittest.TestCase):\n"
                "    def test_ready_known(self):\n"
                "        self.assertIsInstance(app.READY, bool)\n"
            ),
        }
        ready_head_app = {"app.py": "READY = True\n"}

        result = _run_scenario(
            ready_base,
            {
                **ready_head_app,
                "tests/test_runtime.py": (
                    "import unittest\n"
                    "import app\n"
                    "class TestRuntime(unittest.TestCase):\n"
                    "    def setUp(self):\n"
                    "        if not app.READY:\n"
                    "            raise RuntimeError('not ready')\n"
                    "    def test_ready(self):\n"
                    "        self.assertIs(app.READY, True)\n"
                ),
            },
        )
        self.assertFalse(_field(result, "ok"))
        self.assertEqual(_stage(result), "base_setup_error_not_assertion")

        result = _run_scenario(
            ready_base,
            {
                **ready_head_app,
                "tests/test_value.py": (
                    "import unittest\n"
                    "import app\n"
                    "class TestValue(unittest.TestCase):\n"
                    "    def test_ready(self):\n"
                    "        if not app.READY:\n"
                    "            raise ValueError('not ready')\n"
                    "        self.assertIs(app.READY, True)\n"
                ),
            },
        )
        self.assertFalse(_field(result, "ok"))
        self.assertEqual(_stage(result), "base_setup_error_not_assertion")

        result = _run_scenario(
            ready_base,
            {
                **ready_head_app,
                "tests/test_oserror.py": (
                    "import unittest\n"
                    "import app\n"
                    "class TestOSErrorCase(unittest.TestCase):\n"
                    "    def test_ready(self):\n"
                    "        if not app.READY:\n"
                    "            raise OSError('not ready')\n"
                    "        self.assertIs(app.READY, True)\n"
                ),
            },
        )
        self.assertFalse(_field(result, "ok"))
        self.assertEqual(_stage(result), "base_setup_error_not_assertion")

        skip_base = {
            "app.py": "def old():\n    return 1\n",
            "tests/test_existing.py": (
                "import unittest\n"
                "from app import old\n"
                "class TestExisting(unittest.TestCase):\n"
                "    def test_old(self):\n"
                "        self.assertEqual(old(), 1)\n"
            ),
        }
        result = _run_scenario(
            skip_base,
            {
                "app.py": "def old():\n    return 1\ndef new_symbol():\n    return 2\n",
                "tests/test_skip.py": (
                    "import unittest\n"
                    "import app\n"
                    "class TestSkip(unittest.TestCase):\n"
                    "    def test_new_symbol(self):\n"
                    "        if not hasattr(app, 'new_symbol'):\n"
                    "            self.skipTest('new_symbol missing')\n"
                    "        self.assertEqual(app.new_symbol(), 2)\n"
                ),
            },
        )
        self.assertFalse(_field(result, "ok"))
        self.assertEqual(_stage(result), "base_not_red")

        result = _run_scenario(
            skip_base,
            {
                "app.py": "def old():\n    return 1\ndef new_symbol():\n    return 2\n",
                "tests/test_skip.py": (
                    "import unittest\n"
                    "import app\n"
                    "class TestSkipMixed(unittest.TestCase):\n"
                    "    def test_new_symbol(self):\n"
                    "        self.assertEqual(app.new_symbol(), 2)\n"
                    "    def test_skip_mixed(self):\n"
                    "        self.skipTest('new_symbol missing')\n"
                ),
            },
        )
        self.assertFalse(_field(result, "ok"))
        self.assertEqual(_stage(result), "base_setup_error_not_assertion")

        result = _run_scenario(
            skip_base,
            {
                "noop_mod.py": "pass\n",
                "tests/test_noop.py": (
                    "import unittest\n"
                    "import noop_mod\n"
                    "class TestNoop(unittest.TestCase):\n"
                    "    def test_noop_module(self):\n"
                    "        self.assertEqual(noop_mod.__name__, 'noop_mod')\n"
                ),
            },
        )
        self.assertFalse(_field(result, "ok"))
        self.assertEqual(_stage(result), "base_setup_error_not_assertion")

    def test_unrelated_missing_api_errors_fail_closed(self):
        base = {"app.py": "READY = False\n"}
        for error in (
            "TypeError('unrelated keyword')",
            "AttributeError('unrelated attribute')",
            "NameError('unrelated name')",
            "ImportError('unrelated import')",
            "ModuleNotFoundError('unrelated module')",
        ):
            with self.subTest(error=error):
                result = _run_scenario(base, {
                    "app.py": "READY = True\ndef unrelated_feature():\n    return 1\n",
                    "tests/test_ready.py": (
                        "import unittest\n"
                        "import app\n"
                        "class TestReady(unittest.TestCase):\n"
                        "    def test_ready(self):\n"
                        "        if not app.READY:\n"
                        f"            raise {error}\n"
                        "        self.assertIs(app.READY, True)\n"
                    ),
                })
                self.assertFalse(_field(result, "ok"))
                self.assertEqual(_stage(result), "base_setup_error_not_assertion")

    def test_new_function_parameters_do_not_excuse_unrelated_errors(self):
        base = {"app.py": "READY = False\ndef existing():\n    return None\n"}
        for statement in (
            "unknown_name",
            "app.does_not_exist",
            "import unrelated_missing_module",
            "app.existing(argument=1)",
        ):
            with self.subTest(statement=statement):
                result = _run_scenario(base, {
                    "app.py": base["app.py"].replace("False", "True")
                    + "def helper(name, object, module, attribute, argument):\n    return name\n",
                    "tests/test_ready.py": (
                        "import unittest\n"
                        "import app\n"
                        "class TestReady(unittest.TestCase):\n"
                        "    def test_ready(self):\n"
                        "        if not app.READY:\n"
                        f"            {statement}\n"
                        "        self.assertIs(app.READY, True)\n"
                    ),
                })
                self.assertFalse(_field(result, "ok"))
                self.assertEqual(_stage(result), "base_setup_error_not_assertion")

    def test_new_module_does_not_excuse_errors_on_existing_parent_package(self):
        base = {"pkg/__init__.py": "READY = False\n"}
        for statement in (
            "pkg.does_not_exist",
            "from pkg import does_not_exist",
            "raise ModuleNotFoundError(\"No module named 'pkg'\", name='pkg')",
            "raise ImportError(\"cannot import name 'bogus' from 'pkg'\", name='pkg')",
        ):
            with self.subTest(statement=statement):
                result = _run_scenario(base, {
                    "pkg/__init__.py": "READY = True\n",
                    "pkg/new_mod.py": "VALUE = 1\n",
                    "tests/test_ready.py": (
                        "import unittest\n"
                        "import pkg\n"
                        "class TestReady(unittest.TestCase):\n"
                        "    def test_ready(self):\n"
                        "        if not pkg.READY:\n"
                        f"            {statement}\n"
                        "        from pkg import new_mod\n"
                        "        self.assertEqual(new_mod.VALUE, 1)\n"
                    ),
                })
                self.assertFalse(_field(result, "ok"))
                self.assertEqual(_stage(result), "base_setup_error_not_assertion")

    def test_existing_test_rules_remain_enforced_alongside_missing_api_support(self):
        result = _attribute_error_gate()
        self.assertTrue(_field(result, "ok"))
        self.assertEqual(_stage(result), "red_then_green_verified")

        base = {
            "app.py": "def old():\n    return 1\nclass Router:\n    pass\n",
            "tests/test_existing.py": (
                "import unittest\n"
                "from app import old\n"
                "class TestExisting(unittest.TestCase):\n"
                "    def test_old(self):\n"
                "        self.assertEqual(old(), 1)\n"
            ),
        }
        head = {
            "app.py": (
                "def old():\n    return 2\n"
                "class Router:\n"
                "    def route_explicit(self):\n"
                "        return 'ok'\n"
            ),
            "tests/test_existing.py": (
                "import unittest\n"
                "from app import old\n"
                "class TestExisting(unittest.TestCase):\n"
                "    def test_old(self):\n"
                "        self.assertEqual(old(), 2)\n"
            ),
            "tests/test_router.py": (
                "import unittest\n"
                "from app import LaneSpec\n"
                "class TestLaneSpec(unittest.TestCase):\n"
                "    def setUp(self):\n"
                "        self.spec = LaneSpec('local', explicit_only=True)\n"
                "    def test_explicit_only_flag(self):\n"
                "        self.assertIs(self.spec.explicit_only, True)\n"
            ),
        }
        # The new test above needs LaneSpec on head; add it via Router scenario app.
        head["app.py"] = (
            "def old():\n    return 2\n"
            "class LaneSpec:\n"
            "    def __init__(self, name, explicit_only=False):\n"
            "        self.name = name\n"
            "        self.explicit_only = explicit_only\n"
            "class Router:\n"
            "    def route_explicit(self):\n"
            "        return 'ok'\n"
        )
        base["app.py"] = (
            "def old():\n    return 1\n"
            "class LaneSpec:\n"
            "    def __init__(self, name):\n"
            "        self.name = name\n"
            "class Router:\n    pass\n"
        )
        result = _run_scenario(base, head)
        self.assertFalse(_field(result, "ok"))
        self.assertEqual(_stage(result), "existing_test_behaviour_changed")
