"""Unmocked rejection tests for Story ee8803ac Rule #3 test ratchet."""

import tempfile
import unittest
from pathlib import Path

from sov_qa.test_ratchet import (
    TestRatchetError,
    evaluate_ratchet,
    main,
    parse_junit_counts,
)


def _junit_xml(passed=0, skipped_bodies=()):
    testcases = []
    for index in range(passed):
        testcases.append(
            f'<testcase classname="RatchetSuite" name="test_passed_{index}"/>'
        )
    for index, body in enumerate(skipped_bodies):
        testcases.append(
            '<testcase classname="RatchetSuite" '
            f'name="test_skipped_{index}">{body}</testcase>'
        )
    total = passed + len(skipped_bodies)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<testsuite name="ratchet" tests="{total}">'
        + "".join(testcases)
        + "</testsuite>\n"
    )


class TestEe8803acRule3TestRatchet(unittest.TestCase):
    def _write_xml(self, root, filename, xml_text):
        path = Path(root) / filename
        path.write_text(xml_text, encoding="utf-8")
        return path

    def _write_suite(self, root, filename, passed=0, skipped_bodies=()):
        return self._write_xml(
            root, filename, _junit_xml(passed, skipped_bodies)
        )

    def test_zero_tests_ran_is_rejected(self):
        variants = (
            (
                "empty",
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<testsuite name="ratchet" tests="0"/>\n',
            ),
            (
                "all_skipped",
                _junit_xml(
                    passed=0,
                    skipped_bodies=('<skipped message="documented reason"/>',),
                ),
            ),
        )
        for label, xml_text in variants:
            with self.subTest(variant=label):
                with tempfile.TemporaryDirectory() as directory:
                    junit_path = self._write_xml(
                        directory, f"{label}.xml", xml_text
                    )
                    counts = parse_junit_counts(junit_path)
                    self.assertEqual(counts["ran"], 0)

                    report = evaluate_ratchet(counts)
                    self.assertIs(report["ok"], False)
                    self.assertIn("zero_tests_ran", report["violations"])
                    self.assertEqual(
                        main(["--head-junit", str(junit_path)]), 1
                    )

    def test_dropped_test_count_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            base_path = self._write_suite(directory, "base.xml", passed=10)
            head_path = self._write_suite(directory, "head.xml", passed=9)

            base_counts = parse_junit_counts(base_path)
            head_counts = parse_junit_counts(head_path)
            self.assertEqual(base_counts["ran"], 10)
            self.assertEqual(head_counts["ran"], 9)

            report = evaluate_ratchet(head_counts, base_counts)
            self.assertIs(report["ok"], False)
            self.assertIn("test_count_dropped", report["violations"])
            self.assertEqual(
                main(
                    [
                        "--head-junit",
                        str(head_path),
                        "--base-junit",
                        str(base_path),
                    ]
                ),
                1,
            )

    def test_increased_skip_count_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            base_path = self._write_suite(directory, "base.xml", passed=10)
            head_path = self._write_suite(
                directory,
                "head.xml",
                passed=10,
                skipped_bodies=('<skipped message="documented reason"/>',),
            )

            base_counts = parse_junit_counts(base_path)
            head_counts = parse_junit_counts(head_path)
            self.assertEqual(base_counts["skipped"], 0)
            self.assertEqual(head_counts["skipped"], 1)
            self.assertEqual(head_counts["ran"], base_counts["ran"])

            report = evaluate_ratchet(head_counts, base_counts)
            self.assertIs(report["ok"], False)
            self.assertIn("skip_count_increased", report["violations"])
            self.assertEqual(
                main(
                    [
                        "--head-junit",
                        str(head_path),
                        "--base-junit",
                        str(base_path),
                    ]
                ),
                1,
            )

    def test_reasonless_skip_is_rejected(self):
        variants = (
            ("bare", "<skipped/>"),
            ("whitespace_message", '<skipped message="  "/>'),
        )
        for label, skipped_body in variants:
            with self.subTest(variant=label):
                with tempfile.TemporaryDirectory() as directory:
                    junit_path = self._write_suite(
                        directory,
                        f"{label}.xml",
                        passed=1,
                        skipped_bodies=(skipped_body,),
                    )
                    counts = parse_junit_counts(junit_path)
                    self.assertEqual(counts["skipped"], 1)
                    self.assertEqual(len(counts["reasonless_skips"]), 1)

                    report = evaluate_ratchet(counts)
                    self.assertIs(report["ok"], False)
                    self.assertIn("skip_missing_reason", report["violations"])
                    self.assertEqual(
                        main(["--head-junit", str(junit_path)]), 1
                    )

    def test_valid_pr_adding_tests_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            base_path = self._write_suite(
                directory,
                "base.xml",
                passed=10,
                skipped_bodies=('<skipped message="documented reason"/>',),
            )
            head_path = self._write_suite(
                directory,
                "head.xml",
                passed=12,
                skipped_bodies=('<skipped message="documented reason"/>',),
            )

            base_counts = parse_junit_counts(base_path)
            head_counts = parse_junit_counts(head_path)
            self.assertEqual(base_counts["ran"], 10)
            self.assertEqual(base_counts["skipped"], 1)
            self.assertEqual(head_counts["ran"], 12)
            self.assertEqual(head_counts["skipped"], 1)
            self.assertEqual(head_counts["total"], 13)
            self.assertEqual(head_counts["failures"], 0)
            self.assertEqual(head_counts["errors"], 0)
            self.assertEqual(head_counts["reasonless_skips"], [])

            report = evaluate_ratchet(head_counts, base_counts)
            self.assertIs(report["ok"], True)
            self.assertEqual(report["violations"], [])
            self.assertEqual(
                main(
                    [
                        "--head-junit",
                        str(head_path),
                        "--base-junit",
                        str(base_path),
                    ]
                ),
                0,
            )

    def test_malformed_xml_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            junit_path = self._write_xml(
                directory,
                "malformed.xml",
                '<testsuite><testcase classname="RatchetSuite" '
                'name="broken"></testsuite>\n',
            )

            with self.assertRaises(TestRatchetError) as raised:
                parse_junit_counts(junit_path)
            self.assertEqual(str(raised.exception), "invalid_junit_xml")
            self.assertEqual(main(["--head-junit", str(junit_path)]), 2)


if __name__ == "__main__":
    unittest.main()
