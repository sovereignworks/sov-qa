"""Unmocked rejection tests for Story ee8803ac Rule #4."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from sov_qa.suite_budget import (
    SuiteBudgetError,
    check_suite_budget,
    parse_junit_durations,
    run_command_with_budget,
)


class SuiteBudgetRejectionTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory(
            prefix="ee8803ac-rule4-"
        )
        self.addCleanup(self.temp_directory.cleanup)
        self.junit_path = Path(self.temp_directory.name) / "junit.xml"

    def write_junit(self, durations, *, suite_time, skipped=False):
        suite = ET.Element(
            "testsuite",
            {
                "name": "rule4",
                "tests": str(len(durations)),
                "time": str(suite_time),
            },
        )
        for index, duration in enumerate(durations):
            testcase = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": "rule4",
                    "name": f"test_{index:02d}",
                    "time": str(duration),
                },
            )
            if skipped:
                ET.SubElement(testcase, "skipped")
        ET.ElementTree(suite).write(
            self.junit_path,
            encoding="utf-8",
            xml_declaration=True,
        )

    def assert_cli_result(self, *, exit_code, reason, ok):
        completed = subprocess.run(
            [
                sys.executable,
                "-W",
                "error",
                "-m",
                "sov_qa.suite_budget",
                "--junit",
                str(self.junit_path),
                "--max-suite-s",
                "120.0",
                "--max-test-s",
                "30.0",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        self.assertEqual(
            completed.returncode,
            exit_code,
            msg=(
                f"stdout:\n{completed.stdout}\n"
                f"stderr:\n{completed.stderr}"
            ),
        )
        payload = json.loads(completed.stdout)
        self.assertIs(payload["ok"], ok)
        self.assertEqual(payload["reason"], reason)
        return payload

    def test_slow_individual_test_is_rejected(self):
        self.write_junit(["45.2"], suite_time="45.2")

        result = check_suite_budget(
            self.junit_path,
            max_suite_s=120.0,
            max_test_s=30.0,
        )

        self.assertIs(result["ok"], False)
        self.assertEqual(result["reason"], "per_test_timeout_exceeded")
        self.assertEqual(
            result["slow_tests"],
            [{"id": "rule4::test_00", "time_s": 45.2}],
        )
        self.assert_cli_result(
            exit_code=1,
            reason="per_test_timeout_exceeded",
            ok=False,
        )

    def test_suite_over_two_minutes_is_rejected(self):
        self.write_junit(["5.0"] * 27, suite_time="135.0")

        result = check_suite_budget(
            self.junit_path,
            max_suite_s=120.0,
            max_test_s=30.0,
        )

        self.assertIs(result["ok"], False)
        self.assertEqual(result["reason"], "pr_suite_budget_exceeded")
        self.assertEqual(result["effective_suite_s"], 135.0)
        self.assertEqual(result["ran"], 27)
        self.assertEqual(result["slow_tests"], [])
        self.assert_cli_result(
            exit_code=1,
            reason="pr_suite_budget_exceeded",
            ok=False,
        )

    def test_zero_tests_ran_is_rejected(self):
        cases = (
            ("empty", [], False, 0),
            ("all_skipped", ["0.0", "0.0"], True, 2),
        )
        for label, durations, skipped, expected_skipped in cases:
            with self.subTest(case=label):
                self.write_junit(
                    durations,
                    suite_time="0.0",
                    skipped=skipped,
                )

                result = check_suite_budget(
                    self.junit_path,
                    max_suite_s=120.0,
                    max_test_s=30.0,
                )

                self.assertIs(result["ok"], False)
                self.assertEqual(result["reason"], "zero_tests_ran")
                self.assertEqual(result["ran"], 0)
                self.assertEqual(result["skipped"], expected_skipped)
                self.assert_cli_result(
                    exit_code=1,
                    reason="zero_tests_ran",
                    ok=False,
                )

    def test_real_subprocess_timeout_is_enforced(self):
        result = run_command_with_budget(
            [
                sys.executable,
                "-c",
                "import threading; threading.Event().wait(10.0)",
            ],
            max_suite_s=0.3,
        )

        self.assertIs(result["ok"], False)
        self.assertEqual(result["reason"], "pr_suite_budget_exceeded")
        self.assertEqual(result["max_suite_s"], 0.3)
        # Distinguish prompt timeout enforcement from waiting for the
        # child's entire ten-second execution and rejecting afterward.
        self.assertLess(result["wall_clock_s"], 5.0)

    def test_fast_valid_suite_reports_twenty_slowest_tests(self):
        # A deterministic permutation ensures input is not already sorted.
        hundredths = [(index * 7) % 25 + 1 for index in range(25)]
        durations = [f"0.{value:02d}" for value in hundredths]
        self.write_junit(durations, suite_time="3.25")
        expected_top = [
            {
                "id": f"rule4::test_{index:02d}",
                "time_s": hundredths[index] / 100.0,
            }
            for index in sorted(
                range(25),
                key=lambda index: hundredths[index],
                reverse=True,
            )[:20]
        ]

        parsed = parse_junit_durations(self.junit_path)
        self.assertEqual(parsed["total"], 25)
        self.assertEqual(parsed["durations_top"], expected_top)

        result = check_suite_budget(
            self.junit_path,
            max_suite_s=120.0,
            max_test_s=30.0,
        )

        self.assertIs(result["ok"], True)
        self.assertEqual(result["reason"], "ok")
        self.assertEqual(result["ran"], 25)
        self.assertEqual(len(result["durations_top"]), 20)
        self.assertEqual(result["durations_top"], expected_top)
        times = [entry["time_s"] for entry in result["durations_top"]]
        self.assertEqual(times, sorted(times, reverse=True))

        payload = self.assert_cli_result(
            exit_code=0,
            reason="ok",
            ok=True,
        )
        self.assertEqual(payload["durations_top"], expected_top)

    def test_malformed_xml_fails_closed(self):
        self.junit_path.write_bytes(
            b'<testsuite><testcase name="broken" time="0.1"></testsuite>'
        )

        with self.assertRaisesRegex(
            SuiteBudgetError, r"^invalid_junit_xml$"
        ):
            parse_junit_durations(self.junit_path)

        with self.assertRaisesRegex(
            SuiteBudgetError, r"^invalid_junit_xml$"
        ):
            check_suite_budget(self.junit_path)

        self.assert_cli_result(
            exit_code=1,
            reason="invalid_junit_xml",
            ok=False,
        )


if __name__ == "__main__":
    unittest.main()
