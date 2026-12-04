"""Real Semgrep integration tests for Story ee8803ac Rule #2."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from sov_qa import semgrep_gate


class SemgrepHygieneTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory(prefix="ee8803ac_")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write_source(self, name: str, lines: list[str]) -> Path:
        path = self.root / name
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def write_bad_sleep(self) -> Path:
        expression = "".join(("time.", "sleep", "(1.0)"))
        return self.write_source(
            "test_bad_sleep.py",
            [
                "import time",
                "",
                "def test_bad_sleep():",
                "    " + expression,
            ],
        )

    def write_clean(self) -> Path:
        return self.write_source(
            "test_clean.py",
            [
                "import random",
                "import socket",
                "import tempfile",
                "import threading",
                "from pathlib import Path",
                "",
                "def test_clean():",
                "    event = threading.Event()",
                "    event.set()",
                "    assert event.wait(timeout=0.1)",
                "    with socket.socket() as sock:",
                '        sock.bind(("127.0.0.1", 0))',
                "        assert sock.getsockname()[1] > 0",
                "    with tempfile.TemporaryDirectory() as directory:",
                '        path = Path(directory) / "payload.txt"',
                '        path.write_text("ok", encoding="utf-8")',
                '        assert path.read_text(encoding="utf-8") == "ok"',
                "    rng = random.Random(42)",
                "    assert 1 <= rng.randint(1, 10) <= 10",
            ],
        )

    def assert_rejected(
        self,
        path: Path,
        rule_id: str,
        line: int,
        message: str,
    ) -> None:
        result = semgrep_gate.run_semgrep_hygiene([path])
        self.assertIs(result["ok"], False)
        self.assertEqual(
            result,
            {
                "ok": False,
                "findings": [
                    {
                        "rule_id": rule_id,
                        "path": str(path),
                        "line": line,
                        "message": message,
                    }
                ],
                "rules_path": str(
                    semgrep_gate.pinned_hygiene_rules_path()
                ),
                "targets": [str(path)],
            },
        )

    def test_real_sleep_is_rejected(self) -> None:
        self.assert_rejected(
            self.write_bad_sleep(),
            "test-real-sleep",
            4,
            "Real sleeps slow tests; inject a fake clock or "
            "synchronize on an event.",
        )

    def test_fixed_port_is_rejected(self) -> None:
        port = "".join(("80", "80"))
        expression = "".join(
            ("sock.", 'bind(("127.0.0.1", ', port, "))")
        )
        path = self.write_source(
            "test_bad_port.py",
            [
                "import socket",
                "",
                "def test_bad_port():",
                "    with socket.socket() as sock:",
                "        " + expression,
            ],
        )
        self.assert_rejected(
            path,
            "test-fixed-port",
            5,
            "Fixed host ports and fixed Docker container or volume "
            "names collide across workers; publish an ephemeral port "
            "and use a unique name.",
        )

    def test_shared_temporary_path_is_rejected(self) -> None:
        shared_path = "".join(("/t", "mp/", "shared_leak.txt"))
        expression = "".join(
            (
                "    with open(",
                json.dumps(shared_path),
                ', "w", encoding="utf-8") as stream:',
            )
        )
        path = self.write_source(
            "test_bad_temp_path.py",
            [
                "def test_bad_temp_path():",
                expression,
                '        stream.write("fixture")',
            ],
        )
        self.assert_rejected(
            path,
            "test-temp-path",
            2,
            "Shared temporary paths leak across runs; create paths "
            "beneath tmp_path.",
        )

    def test_unseeded_random_is_rejected(self) -> None:
        expression = "".join(("rand", "om.", "randint", "(1, 10)"))
        path = self.write_source(
            "test_bad_random.py",
            [
                "import random",
                "",
                "def test_bad_random():",
                "    assert " + expression + " >= 1",
            ],
        )
        self.assert_rejected(
            path,
            "test-unseeded-random",
            4,
            "Unseeded randomness makes failures irreproducible; "
            "use random.Random with a seed.",
        )

    def test_clean_source_passes(self) -> None:
        path = self.write_clean()
        result = semgrep_gate.run_semgrep_hygiene([path])
        self.assertIs(result["ok"], True)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["targets"], [str(path)])
        self.assertEqual(
            result["rules_path"],
            str(semgrep_gate.pinned_hygiene_rules_path()),
        )

    def test_missing_semgrep_fails_closed(self) -> None:
        path = self.write_clean()
        with self.assertRaises(semgrep_gate.SemgrepGateError) as caught:
            semgrep_gate.run_semgrep_hygiene(
                [path],
                semgrep_bin="/nonexistent/semgrep",
            )
        self.assertEqual(str(caught.exception), "semgrep_not_installed")

    def test_symlink_to_rules_outside_repository_is_rejected(self) -> None:
        path = self.write_clean()
        repository = (
            semgrep_gate.pinned_hygiene_rules_path().parent.parent
        )
        with tempfile.TemporaryDirectory(
            prefix="ee8803ac_external_rules_"
        ) as external_directory:
            external_root = Path(external_directory).resolve()
            self.assertNotEqual(external_root, repository)
            self.assertNotIn(
                repository,
                external_root.parents,
                "This test requires temporary storage outside the repository.",
            )
            external_rules = external_root / "external_rules.yml"
            external_rules.write_text("rules: []\n", encoding="utf-8")
            linked_rules = self.root / "linked_rules.yml"
            linked_rules.symlink_to(external_rules)
            self.assertTrue(linked_rules.is_symlink())

            with self.assertRaises(
                semgrep_gate.SemgrepGateError
            ) as caught:
                semgrep_gate.run_semgrep_hygiene(
                    [path],
                    rules_path=linked_rules,
                )
            self.assertEqual(
                str(caught.exception),
                "hygiene_rules_invalid",
            )

    def test_json_cli_exit_codes(self) -> None:
        cases = (
            (self.write_bad_sleep(), 1, False),
            (self.write_clean(), 0, True),
        )
        for path, expected_code, expected_ok in cases:
            with self.subTest(path=path.name):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    with contextlib.redirect_stderr(stderr):
                        code = semgrep_gate.main(
                            ["--json", str(path)]
                        )

                self.assertEqual(
                    code,
                    expected_code,
                    msg=stderr.getvalue(),
                )
                self.assertEqual(stderr.getvalue(), "")
                payload = json.loads(stdout.getvalue())
                self.assertIs(payload["ok"], expected_ok)
                self.assertEqual(payload["targets"], [str(path)])
                if expected_ok:
                    self.assertEqual(payload["findings"], [])
                else:
                    self.assertEqual(
                        [
                            finding["rule_id"]
                            for finding in payload["findings"]
                        ],
                        ["test-real-sleep"],
                    )


if __name__ == "__main__":
    unittest.main()
