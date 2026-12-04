import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sov_qa.ci_evidence as ci_evidence
import sov_qa.mutation_gate as mutation_gate
import sov_qa.pr_picker as pr_picker

HEAD = "a" * 40
T0 = "2026-01-01T00:00:00Z"
T1 = "2026-01-01T00:01:00Z"
T2 = "2026-01-01T00:02:00Z"
T3 = "2026-01-01T00:03:00Z"


class TwoFamilyReviewTests(unittest.TestCase):
    def _check(self, rid, family, verdict, started, status="completed", conclusion="success"):
        summary = "\n".join((f"head_sha: {HEAD}", f"reviewer_family: {family}", "author_family: codex", f"verdict: {verdict}", ""))
        return {"id": rid, "name": pr_picker.REVIEW_CHECK_NAME, "head_sha": HEAD, "status": status, "conclusion": conclusion, "started_at": started, "app": {"id": pr_picker.REVIEW_APP_ID}, "output": {"summary": summary}}

    def _approves(self):
        return [self._check(1, "claude", "APPROVE", T1), self._check(2, "gemini", "APPROVE", T2)]

    def _result(self, runs):
        with mock.patch.object(pr_picker, "_request", return_value=(200, {}, {"check_runs": runs})), mock.patch.object(pr_picker, "assert_allowed_target", return_value=None):
            return pr_picker.has_two_family_review_checks("o", "sov-qa", HEAD, github_token="t")

    def test_later_unavailable_error_cancels_approves(self):
        runs = self._approves() + [self._check(3, "unavailable", "ERROR", T3)]
        self.assertFalse(self._result(runs))

    def test_later_incomplete_cancels_approves(self):
        for status, started, rid in (("in_progress", T3, 3), ("queued", None, 99), ("in_progress", None, 99)):
            runs = self._approves() + [self._check(rid, "claude", "APPROVE", started, status=status, conclusion=None)]
            self.assertFalse(self._result(runs))
        for output, status, started, rid in (({}, "queued", T3, 3), ({"summary": ""}, "in_progress", None, 99)):
            run = self._check(rid, "claude", "APPROVE", started, status=status, conclusion=None)
            run["output"] = output
            self.assertFalse(self._result(self._approves() + [run]))

    def test_earlier_unavailable_passes_and_same_family_rework_error_cancels(self):
        earlier = [self._check(1, "unavailable", "ERROR", T0), self._check(2, "claude", "APPROVE", T1), self._check(3, "gemini", "APPROVE", T2)]
        self.assertTrue(self._result(earlier))
        for verdict in ("REWORK", "ERROR"):
            runs = self._approves() + [self._check(3, "claude", verdict, T3)]
            self.assertFalse(self._result(runs))
        runs = self._approves() + [self._check(3, "unavailable", "ERROR", T3)]
        self.assertFalse(self._result(runs))


class CiEvidenceMutationTests(unittest.TestCase):
    def test_failed_mutation_stages_are_invalid(self):
        inner = {"tool": "sov_qa.mutation_gate", "mutants": 0, "killed": 0, "survivors": [], "crash_not_kill": []}
        for stage in ("baseline_failed", "mutation_survivors", "mutation_crash_not_kill"):
            payload = {"ok": False, "stage": stage, "mutation": inner}
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "mutation.json"
                path.write_text(json.dumps(payload), encoding="utf-8")
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = ci_evidence.main(["--head-sha", "b" * 40, "--mutation-json", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("invalid_ci_evidence", err.getvalue())
            self.assertEqual(out.getvalue(), "")


class MutationClassificationTests(unittest.TestCase):
    def test_assertion_failure_classification(self):
        both = "FAIL: test_a (t.T)\nERROR: test_b (t.T)\n\nRan 2 tests in 0.01s\n\nFAILED (failures=1, errors=1)\n"
        truncated = "FAIL: test_a (t.T)\nAssertionError: boom\n"
        clean = "FAIL: test_a (t.T)\nAssertionError: boom\n\nRan 2 tests in 0.01s\n\nFAILED (failures=1)\n"
        self.assertFalse(mutation_gate._assertion_failure(both))
        self.assertFalse(mutation_gate._assertion_failure(truncated))
        self.assertTrue(mutation_gate._assertion_failure(clean))
        no_error_header = "Ran 2 tests in 0.01s\n\nFAILED (failures=1, errors=1)\n"
        error_header_only = "ERROR: test_boom (t.T)\n\nRan 2 tests in 0.01s\n\nFAILED (failures=1)\n"
        self.assertFalse(mutation_gate._assertion_failure(no_error_header))
        self.assertFalse(mutation_gate._assertion_failure(error_header_only))
        self.assertTrue(mutation_gate._assertion_failure("Ran 2 tests in 0.01s\n\nFAILED (failures=1)\n"))


if __name__ == "__main__":
    unittest.main()
