import configparser
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import textwrap
import unittest


class ParallelCIConfigurationTests(unittest.TestCase):
    def test_pytest_configuration(self):
        config = configparser.ConfigParser()
        self.assertEqual(config.read("pytest.ini"), ["pytest.ini"])
        self.assertTrue(config.has_section("pytest"))
        self.assertIn(".", config.get("pytest", "pythonpath").split())
        options = shlex.split(config.get("pytest", "addopts"))
        self.assertIn("--strict-markers", options)
        self.assertIn("--durations=20", options)
        self.assertIn(("-W", "error"), list(zip(options, options[1:])))

    def test_parallel_workflow(self):
        workflow = Path(".github/workflows/ci-parallel.yml").read_text(encoding="utf-8")
        commands = re.findall(r"(?m)^\s*run:\s*(.+)$", workflow)
        test_commands = [
            shlex.split(command)
            for command in commands
            if re.search(r"(?:^|\s)-m\s+pytest\b", command)
        ]
        self.assertEqual(len(test_commands), 1)
        options = test_commands[0]
        pairs = list(zip(options, options[1:]))
        self.assertIn(("-n", "auto"), pairs)
        self.assertIn(("-p", "randomly"), pairs)
        self.assertIn(("-W", "error"), pairs)
        self.assertIn("--durations=20", options)
        timeouts = [option for option in options if option.startswith("--timeout=")]
        self.assertEqual(len(timeouts), 1)
        self.assertGreater(float(timeouts[0].split("=", 1)[1]), 0)

        install_commands = [
            shlex.split(command)
            for command in commands
            if re.search(r"(?:^|\s)-m\s+pip\s+install\b", command)
        ]
        self.assertEqual(len(install_commands), 1)
        dependencies = install_commands[0]
        expected_pins = {
            "pytest": "8.3.5",
            "pytest-xdist": "3.6.1",
            "pytest-randomly": "3.16.0",
            "pytest-timeout": "2.3.1",
        }
        for package, version in expected_pins.items():
            with self.subTest(package=package):
                self.assertIn(f"{package}=={version}", dependencies)

    def test_reversed_order_exposes_hidden_coupling(self):
        fixture_source = textwrap.dedent('''\
            import sys
            import unittest

            state = {}

            class CoupledTests(unittest.TestCase):
                def test_a_initialize(self):
                    state["ready"] = True

                def test_b_consume(self):
                    self.assertTrue(
                        state.get("ready", False),
                        "hidden coupling: initialization must run first",
                    )

            names = sorted(unittest.defaultTestLoader.getTestCaseNames(CoupledTests))
            if sys.argv[1] == "reversed":
                names.reverse()
            elif sys.argv[1] != "alphabetical":
                raise ValueError("unknown execution order")
            print("ORDER=" + ",".join(names), flush=True)
            suite = unittest.TestSuite(CoupledTests(name) for name in names)
            result = unittest.TextTestRunner(verbosity=2).run(suite)
            sys.exit(0 if result.wasSuccessful() else 1)
        ''')
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "coupled_fixture.py"
            fixture.write_text(fixture_source, encoding="utf-8")
            results = {}
            for order in ("alphabetical", "reversed"):
                results[order] = subprocess.run(
                    [sys.executable, "-I", str(fixture), order],
                    cwd=directory,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )

        alphabetical = results["alphabetical"]
        reversed_result = results["reversed"]
        self.assertEqual(alphabetical.returncode, 0, alphabetical.stdout + alphabetical.stderr)
        self.assertIn("ORDER=test_a_initialize,test_b_consume", alphabetical.stdout)
        self.assertIn("Ran 2 tests", alphabetical.stderr)
        self.assertIn("OK", alphabetical.stderr)
        self.assertEqual(reversed_result.returncode, 1, reversed_result.stdout + reversed_result.stderr)
        self.assertIn("ORDER=test_b_consume,test_a_initialize", reversed_result.stdout)
        self.assertIn("Ran 2 tests", reversed_result.stderr)
        self.assertIn("FAIL: test_b_consume", reversed_result.stderr)
        self.assertIn("hidden coupling: initialization must run first", reversed_result.stderr)
        self.assertIn("FAILED (failures=1)", reversed_result.stderr)


if __name__ == "__main__":
    unittest.main()
