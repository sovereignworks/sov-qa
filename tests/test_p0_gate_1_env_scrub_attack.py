import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_qa import red_green_gate
from sov_qa._env_scrub import build_scrubbed_env
from sov_qa._mutate_strengthen import _discover_test_methods_with_status
from sov_qa.red_green_gate import _run

FORBIDDEN_ENV = {
    "GITHUB_TOKEN": "ghp_should_not_leak",
    "ACTIONS_RUNTIME_TOKEN": "actions_should_not_leak",
    "OPENAI_API_KEY": "openai_should_not_leak",
    "AWS_SECRET_ACCESS_KEY": "aws_should_not_leak",
    "SOV_AGILE_TOKENS": "sov_should_not_leak",
    "AUTH_COOKIE": "cookie_should_not_leak",
    "RANDOM_UNLISTED_HOST_VAR": "unlisted_should_not_leak",
    "PYTHONSTARTUP": "/tmp/evil_startup.py",
}

PROBE_SOURCE = '''
import json
import os
import unittest
from pathlib import Path

Path(os.environ["HOME"], "observed_env.json").write_text(
    json.dumps(dict(os.environ)), encoding="utf-8"
)


class EnvProbeTest(unittest.TestCase):
    def test_probe_runs(self):
        self.assertEqual(os.environ.get("PYTHONDONTWRITEBYTECODE"), "1")
        self.assertEqual(os.environ.get("PYTHONNOUSERSITE"), "1")
'''

GATE_PROBE_SOURCE = '''
import os
import unittest
from pathlib import Path

FORBIDDEN = (
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "UNLISTED_HOST_VAR",
)


def _record_leak():
    leaked = [key for key in FORBIDDEN if key in os.environ]
    if leaked:
        Path(os.environ["HOME"], "leaked_sentinel.txt").write_text(
            ",".join(leaked), encoding="utf-8"
        )


_record_leak()


class GateProbeTest(unittest.TestCase):
    def test_no_forbidden_env(self):
        leaked = [key for key in FORBIDDEN if key in os.environ]
        if leaked:
            _record_leak()
        self.assertEqual(leaked, [])
'''


class EnvScrubAttackTest(unittest.TestCase):
    def test_discovery_subprocess_cannot_see_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td).resolve()
            (tree / "test_env_probe.py").write_text(PROBE_SOURCE, encoding="utf-8")
            tests_dir = tree / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            (tests_dir / "test_env_probe.py").write_text(PROBE_SOURCE, encoding="utf-8")
            with mock.patch.dict(os.environ, FORBIDDEN_ENV):
                methods, ok, errors = _discover_test_methods_with_status(str(tree))
            self.assertEqual(errors, [])
            self.assertEqual(ok, True)
            self.assertIn("test_probe_runs", "\n".join(f"{p}::{q}" for p, q in methods))
            observed = json.loads(
                (tree / "observed_env.json").read_text(encoding="utf-8")
            )
            for key in FORBIDDEN_ENV:
                self.assertNotIn(key, observed)
            self.assertEqual(observed["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertEqual(observed["PYTHONNOUSERSITE"], "1")
            self.assertEqual(observed["HOME"], str(tree))
            self.assertEqual(observed["TMPDIR"], str(tree))
            self.assertEqual(observed["TEMP"], str(tree))
            self.assertEqual(observed["TMP"], str(tree))

    def test_explicit_pass_env_and_blocked_pass_env(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td).resolve()
            source = {
                "PATH": "/usr/bin",
                "CUSTOM_PLAIN_FLAG": "enabled",
                "CUSTOM_NONSECRET_FLAG": "nonsecret_should_not_leak",
                "GITHUB_TOKEN": "ghp_should_not_leak",
                "MY_SECRET_VAL": "secret_should_not_leak",
                "PYTHONOPTIMIZE": "2",
            }
            passed = build_scrubbed_env(
                tree, pass_env=("CUSTOM_PLAIN_FLAG",), source_env=dict(source)
            )
            self.assertEqual(passed["CUSTOM_PLAIN_FLAG"], "enabled")
            blocked_nonsecret = build_scrubbed_env(
                tree,
                pass_env=("CUSTOM_NONSECRET_FLAG",),
                source_env=dict(source),
            )
            self.assertNotIn("CUSTOM_NONSECRET_FLAG", blocked_nonsecret)
            blocked = build_scrubbed_env(
                tree,
                pass_env=("GITHUB_TOKEN", "MY_SECRET_VAL", "PYTHONOPTIMIZE"),
                source_env=dict(source),
            )
            self.assertNotIn("GITHUB_TOKEN", blocked)
            self.assertNotIn("MY_SECRET_VAL", blocked)
            self.assertNotIn("PYTHONOPTIMIZE", blocked)

    def test_non_string_source_env_values_raise_type_error(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td).resolve()
            with self.assertRaises(TypeError):
                build_scrubbed_env(tree, source_env={"PATH": 123})
            with self.assertRaises(TypeError):
                build_scrubbed_env(
                    tree,
                    pass_env=("CUSTOM_PLAIN_FLAG",),
                    source_env={"PATH": "/usr/bin", "CUSTOM_PLAIN_FLAG": 123},
                )

    def test_non_string_keys_and_discarded_values_raise_type_error(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td).resolve()
            with self.assertRaises(TypeError):
                build_scrubbed_env(tree, source_env={123: "val"})
            with self.assertRaises(TypeError):
                build_scrubbed_env(
                    tree, source_env={"PATH": "/usr/bin", 123: "val"}
                )
            with self.assertRaises(TypeError):
                build_scrubbed_env(tree, source_env={"UNLISTED_VAR": 42})
            with self.assertRaises(TypeError):
                build_scrubbed_env(
                    tree,
                    source_env={"PATH": "/usr/bin", "UNLISTED_VAR": 42},
                )
            with self.assertRaises(TypeError):
                build_scrubbed_env(tree, source_env={"GITHUB_TOKEN": 42})

    def test_dsn_allowlist_still_blocks_secret_dsns(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td).resolve()
            source = {
                "PATH": "/usr/bin",
                "APP_TEST_DSN": "postgres://app_test",
                "APP_RUNTIME_DSN": "postgres://app_runtime",
                "SECRET_TEST_DSN": "postgres://secret_test",
                "TOKEN_RUNTIME_DSN": "postgres://token_runtime",
            }
            env = build_scrubbed_env(tree, source_env=dict(source))
            self.assertEqual(env["APP_TEST_DSN"], "postgres://app_test")
            self.assertEqual(env["APP_RUNTIME_DSN"], "postgres://app_runtime")
            self.assertNotIn("SECRET_TEST_DSN", env)
            self.assertNotIn("TOKEN_RUNTIME_DSN", env)

    def test_non_allowlisted_dsn_suffixes_are_stripped(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td).resolve()
            source = {
                "PATH": "/usr/bin",
                "APP_TEST_DSN": "postgres://app_test",
                "APP_RUNTIME_DSN": "postgres://app_runtime",
                "PROD_DSN": "postgres://prod_should_not_leak",
                "MY_ADMIN_DSN": "postgres://admin_should_not_leak",
                "DATABASE_URL": "postgres://database_should_not_leak",
            }
            env = build_scrubbed_env(tree, source_env=dict(source))
            self.assertEqual(env["APP_TEST_DSN"], "postgres://app_test")
            self.assertEqual(env["APP_RUNTIME_DSN"], "postgres://app_runtime")
            self.assertNotIn("PROD_DSN", env)
            self.assertNotIn("MY_ADMIN_DSN", env)
            self.assertNotIn("DATABASE_URL", env)

    def test_gate_discovery_and_execution_do_not_leak(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td).resolve()
            (tree / "test_gate_probe.py").write_text(GATE_PROBE_SOURCE, encoding="utf-8")
            subprocess.run(["git", "init", "-q", str(tree)], check=True)
            subprocess.run(["git", "-C", str(tree), "add", "test_gate_probe.py"], check=True)
            subprocess.run(
                [
                    "git", "-C", str(tree),
                    "-c", "user.name=Env Scrub Test",
                    "-c", "user.email=env-scrub@example.invalid",
                    "commit", "-q", "-m", "probe",
                ],
                check=True,
            )
            host_env = {
                "GITHUB_TOKEN": "ghp_should_not_leak",
                "OPENAI_API_KEY": "openai_should_not_leak",
                "UNLISTED_HOST_VAR": "unlisted_should_not_leak",
            }
            with mock.patch.dict(os.environ, host_env):
                methods, ok, errors = _discover_test_methods_with_status(str(tree))
                self.assertEqual(errors, [])
                self.assertEqual(ok, True)
                self.assertIn("test_no_forbidden_env", "\n".join(f"{p}::{q}" for p, q in methods))
                self.assertEqual((tree / "leaked_sentinel.txt").exists(), False)
                result = _run(
                    [sys.executable, "-m", "unittest", "test_gate_probe", "-v"],
                    str(tree),
                    10,
                )
            self.assertEqual(result.returncode, 0)
            self.assertEqual((tree / "leaked_sentinel.txt").exists(), False)

    def test_scrubbed_env_is_isolated_from_source(self):
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td).resolve()
            source = {
                "PATH": "/usr/bin",
                "GITHUB_TOKEN": "ghp_should_not_leak",
            }
            env = build_scrubbed_env(tree, source_env=source)
            self.assertNotIn("GITHUB_TOKEN", env)
            env["PATH"] = "/mutated"
            self.assertEqual(source["PATH"], "/usr/bin")
            source["LATE_HOST_VAR"] = "late"
            self.assertNotIn("LATE_HOST_VAR", env)
            self.assertEqual(env["HOME"], str(tree))
            self.assertEqual(env["TMPDIR"], str(tree))

    def test_blocked_parts_reexported_from_red_green_gate(self):
        self.assertIn("TOKEN", red_green_gate.BLOCKED_ENV_PARTS)
        self.assertIn("SECRET", red_green_gate.BLOCKED_ENV_PARTS)
        self.assertIn("COOKIE", red_green_gate.BLOCKED_ENV_PARTS)
        self.assertIn("AUTH", red_green_gate.BLOCKED_ENV_PARTS)


if __name__ == "__main__":
    unittest.main()
