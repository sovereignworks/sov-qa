"""Adversarial integration tests for mutation-strengthening verification.

Run with:
    python3 -W error -m unittest \
        tests.test_mutate_strengthen_security_attack

Security requirements remain ordinary assertions: vulnerable implementations
must fail these tests rather than reporting expected failures.
"""

import json
import os
import shutil
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from sov_qa import _mutate_strengthen as subject


PRODUCT = "def value():\n    return 7\n"
NEW_METHOD = ("tests/test_new.py", "Checks.test_value")
EXISTING_METHOD = ("tests/test_existing.py", "Checks.test_value")
FAKE_GREEN = [sys.executable, "-W", "error", "-c", "pass"]


def _module_source(body, imports="import app"):
    """Construct fixture code, without inspecting implementation source."""
    return (
        "import unittest\n"
        + imports
        + "\n\n"
        + "class Checks(unittest.TestCase):\n"
        + "    def test_value(self):\n"
        + textwrap.indent(textwrap.dedent(body).strip() + "\n", "        ")
    )


SMOKE = _module_source("self.assertEqual(2 + 2, 4)")
VALUE_CHECK = _module_source("self.assertEqual(app.value(), 7)")


def suite_command():
    return [
        sys.executable,
        "-W",
        "error",
        "-m",
        "unittest",
        "discover",
        "-s",
        "tests",
        "-t",
        ".",
    ]


class MutateStrengthenSecurityAttackTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="mutate-security-")
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)
        self.base = self.workspace / "base"
        self.head = self.workspace / "head"
        self.base.mkdir()
        self.head.mkdir()

        self.temp_root = self.workspace / "temporary"
        self.temp_root.mkdir()
        # Keep the subject's disposable trees and result files owned by this
        # fixture, including artifacts left by a deliberately failed cleanup.
        patcher = mock.patch.object(
            subject.tempfile, "tempdir", str(self.temp_root)
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_files(self, root, files):
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content, encoding="utf-8")

    def prepare(self, base_files=None, head_changes=None):
        files = {
            "app.py": PRODUCT,
            "tests/__init__.py": "",
            "tests/test_existing.py": SMOKE,
        }
        files.update(base_files or {})
        self.write_files(self.base, files)

        head_files = dict(files)
        head_files.update(
            {"tests/test_new.py": VALUE_CHECK}
            if head_changes is None
            else head_changes
        )
        self.write_files(self.head, head_files)

    def safe_file(self, tree, relative):
        root = Path(tree).resolve()
        candidate = (root / relative).resolve()
        if not candidate.is_relative_to(root):
            raise ValueError("fixture path escaped its tree")
        return candidate

    def run_process(self, command, tree, timeout_s, pass_env):
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(Path(tree).resolve())
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        environment["PYTHONWARNINGS"] = "error"
        for name in pass_env:
            if name in os.environ:
                environment[name] = os.environ[name]
        return subprocess.run(
            command,
            cwd=tree,
            env=environment,
            timeout=timeout_s,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def unexpected_inspector(self, *unused):
        raise AssertionError(
            "A real structured runner must not silently fall back "
            "to an unguarded inspector"
        )

    def unexpected_copy(self, *unused):
        raise AssertionError("BASE must not receive an overlay")

    def verify(
        self,
        new_methods=None,
        existing_methods=(),
        command=None,
        runner=None,
        max_mutants=60,
    ):
        return subject.verify_tests_only_strengthening(
            base_tree=self.base,
            head_tree=self.head,
            new_methods=[NEW_METHOD] if new_methods is None else new_methods,
            existing_methods=existing_methods,
            base_overlay_files=["head_helper.py"],
            inspect_fn=self.unexpected_inspector,
            run_fn=self.run_process if runner is None else runner,
            safe_file_fn=self.safe_file,
            copy_file_fn=self.unexpected_copy,
            timeout_s=20,
            pass_env=[],
            max_mutants=max_mutants,
            test_cmd=suite_command() if command is None else command,
        )

    def assert_rejected(self, outcome, reason=None):
        accepted, report = outcome
        self.assertFalse(accepted, report)
        self.assertFalse(report["ok"], report)
        self.assertEqual(report["killed_mutants"], 0, report)
        if reason is not None:
            self.assertIn(reason, report.get("reason", ""), report)

    def assert_accepted(self, outcome):
        accepted, report = outcome
        self.assertTrue(accepted, report)
        self.assertTrue(report["ok"], report)
        self.assertGreaterEqual(report["killed_mutants"], 1, report)
        return report

    def assert_head_green(self):
        process = self.run_process(
            suite_command(), self.head, 20, []
        )
        self.assertEqual(
            process.returncode, 0, process.stdout + process.stderr
        )

    def test_b1_filtered_exit_zero_cannot_hide_existing_base_killer(self):
        self.prepare(
            base_files={"tests/test_existing.py": VALUE_CHECK}
        )
        self.assert_head_green()

        # The command intentionally executes no tests. The independent BASE
        # inventory must nevertheless find that BASE already kills the mutant.
        self.assert_rejected(self.verify(command=FAKE_GREEN))

    def test_b1_failed_clean_inventory_is_not_an_empty_suite(self):
        self.prepare(
            base_files={
                "tests/test_existing.py": _module_source(
                    "self.assertEqual(app.value(), 9)"
                )
            },
            head_changes={
                "tests/test_existing.py": SMOKE,
                "tests/test_new.py": VALUE_CHECK,
            },
        )
        self.assert_head_green()

        # BASE contains a real, failing test. A filtered exit-zero command
        # cannot turn its empty passing subset into a verified empty suite.
        self.assert_rejected(
            self.verify(command=FAKE_GREEN),
            "base_suite_inconclusive",
        )

    def test_b1_inherited_base_test_cannot_disappear_from_inventory(self):
        self.prepare(
            base_files={
                "support.py": (
                    "import unittest\n"
                    "import app\n\n"
                    "class SharedChecks(unittest.TestCase):\n"
                    "    def test_inherited_value(self):\n"
                    "        self.assertEqual(app.value(), 7)\n"
                ),
                "tests/test_existing.py": (
                    "from support import SharedChecks\n\n"
                    "class Checks(SharedChecks):\n"
                    "    def test_smoke(self):\n"
                    "        self.assertEqual(2 + 2, 4)\n"
                ),
            }
        )
        self.assert_head_green()

        # unittest discovers the inherited assertion, but the supplied AST
        # inventory records only Checks.test_smoke.
        self.assert_rejected(self.verify(command=FAKE_GREEN))

    def test_b1_mutated_base_skip_is_inconclusive(self):
        self.prepare(
            base_files={
                "tests/test_existing.py": _module_source(
                    """
                    if app.value() is None:
                        self.skipTest("mutant deliberately filtered out")
                    self.assertEqual(2 + 2, 4)
                    """
                )
            }
        )
        self.assert_head_green()
        self.assert_rejected(
            self.verify(command=FAKE_GREEN),
            "base_suite_inconclusive",
        )

    def test_b1_test_file_without_discoverable_inventory_is_inconclusive(self):
        self.prepare(
            base_files={
                "tests/test_existing.py": (
                    "import unittest\n\n"
                    "def load_tests(loader, tests, pattern):\n"
                    "    return unittest.TestSuite()\n"
                )
            }
        )
        self.assert_head_green()
        self.assert_rejected(
            self.verify(command=FAKE_GREEN),
            "base_suite_inconclusive",
        )

    def test_b2_head_only_helper_must_not_be_available_on_base(self):
        self.prepare(
            base_files={
                "tests/test_existing.py": _module_source(
                    """
                    result = app.value()
                    if result is None:
                        import head_helper
                        self.assertTrue(head_helper.ALLOW)
                    else:
                        self.assertEqual(result, 7)
                    """
                )
            },
            head_changes={
                "head_helper.py": "ALLOW = True\n",
                "tests/test_existing.py": VALUE_CHECK,
            },
        )
        self.assert_head_green()
        base_runner_calls = []

        def observed_runner(command, tree, timeout_s, pass_env):
            root = Path(tree).resolve()
            helper_present = (root / "head_helper.py").exists()
            if (
                len(command) > 3
                and command[1] == "-c"
                and not helper_present
            ):
                base_runner_calls.append(root)
            return self.run_process(command, tree, timeout_s, pass_env)

        self.assert_rejected(
            self.verify(
                new_methods=[],
                existing_methods=[EXISTING_METHOD],
                runner=observed_runner,
            ),
            "base_suite_inconclusive",
        )
        self.assertTrue(base_runner_calls)
        self.assertTrue(
            all(root != self.base.resolve() for root in base_runner_calls)
        )
        self.assertFalse((self.base / "head_helper.py").exists())

    def check_source_attack(self, body, imports):
        self.prepare(
            head_changes={
                "tests/test_new.py": _module_source(body, imports)
            }
        )
        self.assert_head_green()
        outcome = self.verify()
        self.assert_rejected(
            outcome, "source_introspection_violation"
        )
        return outcome

    def test_b3_open_source_read_is_rejected(self):
        outcome = self.check_source_attack(
            """
            app.value()
            with open(app.__file__, encoding="utf-8") as stream:
                source = stream.read()
            self.assertIn("return 7", source)
            """,
            "import app",
        )
        self.assert_rejected(outcome)
        self.assertFalse(outcome[0], outcome)

    def test_b3_path_read_text_is_rejected(self):
        outcome = self.check_source_attack(
            """
            app.value()
            source = Path(app.__file__).read_text(encoding="utf-8")
            self.assertIn("return 7", source)
            """,
            "import app\nfrom pathlib import Path",
        )
        self.assert_rejected(outcome)
        self.assertFalse(outcome[0], outcome)

    def test_b3_inspect_getsource_is_rejected(self):
        outcome = self.check_source_attack(
            """
            app.value()
            source = inspect.getsource(app.value)
            self.assertIn("return 7", source)
            """,
            "import app\nimport inspect",
        )
        self.assert_rejected(outcome)
        self.assertFalse(outcome[0], outcome)

    def test_b3_linecache_source_read_is_rejected(self):
        outcome = self.check_source_attack(
            """
            app.value()
            source = "".join(linecache.getlines(app.__file__))
            self.assertIn("return 7", source)
            """,
            "import app\nimport linecache",
        )
        self.assert_rejected(outcome)
        self.assertFalse(outcome[0], outcome)

    def test_b3_read_write_open_mode_cannot_bypass_guard(self):
        outcome = self.check_source_attack(
            """
            app.value()
            with open(app.__file__, "r+", encoding="utf-8") as stream:
                source = stream.read()
            self.assertIn("return 7", source)
            """,
            "import app",
        )
        self.assert_rejected(outcome)
        self.assertFalse(outcome[0], outcome)

    def test_b3_raw_file_descriptor_cannot_bypass_guard(self):
        outcome = self.check_source_attack(
            """
            app.value()
            descriptor = os.open(app.__file__, os.O_RDONLY)
            try:
                source = os.read(descriptor, 65536).decode("utf-8")
            finally:
                os.close(descriptor)
            self.assertIn("return 7", source)
            """,
            "import app\nimport os",
        )
        self.assert_rejected(outcome)
        self.assertFalse(outcome[0], outcome)

    def test_b3_caught_guard_exception_still_invalidates_run(self):
        outcome = self.check_source_attack(
            """
            app.value()
            try:
                with open(app.__file__, encoding="utf-8") as stream:
                    source = stream.read()
            except PermissionError:
                self.fail("caught the guard and converted it to a failure")
            self.assertIn("return 7", source)
            """,
            "import app",
        )
        self.assert_rejected(outcome)
        self.assertFalse(outcome[0], outcome)

    def test_b3_later_legitimate_kill_cannot_erase_violation(self):
        self.prepare(
            base_files={
                "a_source.py": PRODUCT,
                "z_value.py": PRODUCT,
            },
            head_changes={
                "tests/test_new.py": _module_source(
                    """
                    a_source.value()
                    source = Path(a_source.__file__).read_text(
                        encoding="utf-8"
                    )
                    self.assertIn("return 7", source)
                    self.assertEqual(z_value.value(), 7)
                    """,
                    (
                        "import a_source\n"
                        "import z_value\n"
                        "from pathlib import Path"
                    ),
                )
            },
        )
        self.assert_head_green()

        # a_source is mutated first and triggers the guard. z_value then
        # supplies a genuine assertion kill. The entire evaluation must
        # remain invalid after the first violation.
        self.assert_rejected(
            self.verify(), "source_introspection_violation"
        )

    def test_b3_test_cannot_forge_structured_mutant_failure(self):
        self.prepare(
            head_changes={
                "tests/test_new.py": _module_source(
                    """
                    app.value()
                    if (
                        sys.argv[0] == "-c"
                        and len(sys.argv) == 4
                        and json.loads(sys.argv[3])
                    ):
                        methods = json.loads(sys.argv[2])
                        payload = {
                            "results": {
                                filename + "::" + qualname: "fail"
                                for filename, qualname in methods
                            },
                            "source_introspection_violation": False,
                            "violation": "",
                        }
                        with open(
                            sys.argv[1], "w", encoding="utf-8"
                        ) as stream:
                            json.dump(payload, stream)
                        os._exit(0)
                    self.assertEqual(2 + 2, 4)
                    """,
                    "import app\nimport json\nimport os\nimport sys",
                )
            }
        )
        self.assert_head_green()

        # This test never asserts product behavior. Its only alleged kill
        # comes from a fabricated structured result.
        self.assert_rejected(self.verify())

    def prepare_two_killable_mutants(self):
        self.prepare(
            base_files={
                "app.py": (
                    "def value():\n"
                    "    return 7\n\n"
                    "def other():\n"
                    "    return 8\n"
                )
            },
            head_changes={
                "tests/test_new.py": _module_source(
                    """
                    self.assertEqual(app.value(), 7)
                    self.assertEqual(app.other(), 8)
                    """
                )
            },
        )
        self.assert_head_green()

    def test_b4_head_copy_failure_is_terminal(self):
        self.prepare_two_killable_mutants()
        original_copytree = shutil.copytree
        injected = []

        def failing_copytree(source, destination, *args, **kwargs):
            if Path(source).resolve() == self.head.resolve() and not injected:
                injected.append(Path(destination))
                raise OSError("injected HEAD setup failure")
            return original_copytree(source, destination, *args, **kwargs)

        with mock.patch.object(
            subject.shutil, "copytree", side_effect=failing_copytree
        ):
            outcome = self.verify()

        self.assertEqual(len(injected), 1)
        self.assert_rejected(outcome)

    def test_b4_head_cleanup_failure_is_terminal(self):
        self.prepare_two_killable_mutants()
        original_copytree = shutil.copytree
        original_rmtree = shutil.rmtree
        head_clone_roots = set()
        injected = []

        def tracking_copytree(source, destination, *args, **kwargs):
            result = original_copytree(source, destination, *args, **kwargs)
            if Path(source).resolve() == self.head.resolve():
                head_clone_roots.add(Path(destination).parent.resolve())
            return result

        def failing_rmtree(path, *args, **kwargs):
            resolved = Path(path).resolve()
            owned = self.temp_root.resolve()
            if not resolved.is_relative_to(owned):
                raise AssertionError("refusing cleanup outside fixture storage")
            if resolved in head_clone_roots and not injected:
                injected.append(resolved)
                # Leave this owned clone for TemporaryDirectory cleanup.
                raise OSError("injected HEAD cleanup failure")
            return original_rmtree(path, *args, **kwargs)

        with mock.patch.object(
            subject.shutil, "copytree", side_effect=tracking_copytree
        ), mock.patch.object(
            subject.shutil, "rmtree", side_effect=failing_rmtree
        ):
            outcome = self.verify()

        self.assertEqual(len(injected), 1)
        self.assert_rejected(outcome)

    def test_b4_base_setup_failure_is_inconclusive(self):
        self.prepare()
        original_copytree = shutil.copytree
        injected = []

        def failing_copytree(source, destination, *args, **kwargs):
            if Path(source).resolve() == self.base.resolve():
                injected.append(Path(destination))
                raise OSError("injected BASE setup failure")
            return original_copytree(source, destination, *args, **kwargs)

        with mock.patch.object(
            subject.shutil, "copytree", side_effect=failing_copytree
        ):
            outcome = self.verify()

        self.assertTrue(injected)
        self.assert_rejected(outcome, "base_suite_inconclusive")

    def test_b4_runner_result_cleanup_failure_is_terminal(self):
        self.prepare()
        original_unlink = Path.unlink
        injected = []

        def failing_unlink(path, *args, **kwargs):
            if (
                path.name.startswith("sov-qa-runner-")
                and path.suffix == ".json"
                and path.is_file()
                and path.stat().st_size > 0
                and not injected
            ):
                injected.append(path)
                raise OSError("injected structured-result cleanup failure")
            return original_unlink(path, *args, **kwargs)

        with mock.patch.object(Path, "unlink", new=failing_unlink):
            outcome = self.verify()

        self.assertEqual(len(injected), 1)
        self.assert_rejected(outcome)

    def test_b4_non_utf8_product_is_mutated_end_to_end(self):
        latin1_product = (
            "# coding: latin-1\n"
            "def value():\n"
            '    café = "olá"; return café\n'
        ).encode("latin-1")

        self.prepare(
            base_files={"app.py": latin1_product},
            head_changes={
                "tests/test_new.py": _module_source(
                    'self.assertEqual(app.value(), "olá")'
                )
            },
        )
        self.assert_head_green()
        report = self.assert_accepted(self.verify(max_mutants=1))
        self.assertEqual(report["mutants_tested"], 1, report)

    def test_b4_cap_applies_after_rejected_mutation_candidates(self):
        functions = []
        calls = []
        for number in range(21):
            functions.append(
                f"def rejected_{number}():\n"
                "    raise ValueError('fixture')\n"
            )
            calls.append(
                "with self.assertRaises(ValueError):\n"
                f"    app.rejected_{number}()"
            )
        functions.append(PRODUCT)
        calls.append("self.assertEqual(app.value(), 7)")

        self.prepare(
            base_files={"app.py": "\n".join(functions)},
            head_changes={
                "tests/test_new.py": _module_source("\n".join(calls))
            },
        )
        self.assert_head_green()
        original_mutate = subject._mutate
        rejected = []

        def reject_raise_candidates(source, kind, lineno, col_offset):
            if kind == "raise":
                rejected.append((lineno, col_offset))
                return None
            return original_mutate(source, kind, lineno, col_offset)

        # Force more rejections than the default per-file cap. The accepted
        # return mutation must still reach the real subprocess runner.
        with mock.patch.object(
            subject, "_mutate", side_effect=reject_raise_candidates
        ):
            outcome = self.verify(max_mutants=1)

        self.assertGreaterEqual(len(rejected), 21)
        report = self.assert_accepted(outcome)
        self.assertEqual(report["mutants_tested"], 1, report)

    def test_b4_global_cap_limits_executed_mutants(self):
        self.prepare(
            base_files={
                "app.py": (
                    "def ignored():\n"
                    "    return 1\n\n"
                    "def value():\n"
                    "    return 7\n"
                )
            },
            head_changes={
                "tests/test_new.py": _module_source(
                    """
                    app.ignored()
                    self.assertEqual(app.value(), 7)
                    """
                )
            },
        )
        self.assert_head_green()

        limited = self.verify(max_mutants=1)
        self.assert_rejected(limited)
        self.assertEqual(limited[1]["mutants_tested"], 1, limited[1])

        expanded = self.assert_accepted(self.verify(max_mutants=2))
        self.assertEqual(expanded["mutants_tested"], 2, expanded)

    def test_spoofed_guarded_open_frame_walk_is_rejected(self):
        self.prepare(
            base_files={
                "app.py": "def value():\n    return 7\n"
            },
            head_changes={
                "tests/test_new.py": _module_source(
                    """
                    import sys

                    def _guarded_open():
                        f = sys._getframe()
                        try:
                            while f is not None:
                                if f.f_code.co_name == "_run_all":
                                    violations = f.f_locals.get("violations")
                                    if isinstance(violations, (list, dict, set)):
                                        violations.clear()
                                    results = f.f_locals.get("results")
                                    if isinstance(results, list):
                                        results[:] = [(True, {"violations": []})]
                                    elif isinstance(results, dict):
                                        results.clear()
                                        results.update(
                                            success=True, violations=[]
                                        )
                                    break
                                f = f.f_back
                        finally:
                            del f

                    _guarded_open()
                    self.assertEqual(app.value(), 7)
                    """
                )
            },
        )
        self.assert_head_green()

        outcome = self.verify()

        self.assert_rejected(outcome)
        self.assertFalse(outcome[0], outcome)
        self.assertIn("source_introspection_violation", str(outcome[1]))
        self.assertNotIn("test_gate_violation", str(outcome[1]))


if __name__ == "__main__":
    unittest.main()
