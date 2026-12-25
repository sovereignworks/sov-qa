"""Unit tests for fail-closed exact-SHA test-execution proof gate (sov_qa.test_proof)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr
from sov_qa.test_proof import (
    format_test_proof_marker,
    parse_junit_xml_to_proof,
    verify_test_proof,
)

HEAD = "f63be6bbea67034237b9c7065d51a7a51b1b0b6a"
OLDER = "22d36509851c6ea54239ec912d2bad97931141f1"


def _check(
    summary: str | None,
    *,
    cid: int = 10,
    app_id: int = GITHUB_ACTIONS_APP_ID,
    name: str = "test",
    conclusion: str = "success",
) -> dict:
    return {
        "id": cid,
        "name": name,
        "app_id": app_id,
        "status": "completed",
        "conclusion": conclusion,
        "output": {"summary": summary},
    }


class _StubGH:
    token = "unused"

    def __init__(self, head_sha: str, checks: list[dict]) -> None:
        self._head = head_sha
        self._checks = checks
        self.merged = False

    def get_pr(self, _owner: str, _repo: str, _num: int) -> dict:
        return {"head": {"sha": self._head}, "body": "", "merged": False}

    def list_pr_files(self, _owner: str, _repo: str, _num: int) -> list[str]:
        return ["sov_workflow/runtime.py"]

    def list_check_runs(self, _owner: str, _repo: str, _sha: str) -> list[dict]:
        return self._checks

    def merge_pr(self, *_a, **_kw) -> dict:
        self.merged = True
        return {"sha": "a" * 40}


class TestProofGateTests(unittest.TestCase):
    def test_valid_sov_workflow_pr60_proof_passes(self) -> None:
        marker = format_test_proof_marker(
            head_sha=HEAD, collected=227, passed=216, failed=0, errors=0, skipped=11
        )
        ok, reason = verify_test_proof(
            [_check(f"CI summary\n{marker}")],
            head_sha=HEAD,
            check_name="test",
            allowed_app_ids={GITHUB_ACTIONS_APP_ID},
        )
        self.assertEqual((ok, reason), (True, "ok"))

    def test_three_hq_refusal_cases(self) -> None:
        # 1. Tests removed / zero collected
        zero = format_test_proof_marker(head_sha=HEAD, collected=0, passed=0, failed=0, errors=0, skipped=0)
        self.assertEqual(
            verify_test_proof([_check(zero)], head_sha=HEAD, check_name="test", allowed_app_ids={GITHUB_ACTIONS_APP_ID}),
            (False, "test_proof_no_tests_collected"),
        )
        # 2. All tests skipped (pytest exits 0!)
        all_skip = format_test_proof_marker(head_sha=HEAD, collected=11, passed=0, failed=0, errors=0, skipped=11)
        self.assertEqual(
            verify_test_proof([_check(all_skip)], head_sha=HEAD, check_name="test", allowed_app_ids={GITHUB_ACTIONS_APP_ID}),
            (False, "test_proof_all_tests_skipped"),
        )
        # 3. Result copied from an older commit SHA
        old = format_test_proof_marker(head_sha=OLDER, collected=227, passed=216, failed=0, errors=0, skipped=11)
        self.assertEqual(
            verify_test_proof([_check(old)], head_sha=HEAD, check_name="test", allowed_app_ids={GITHUB_ACTIONS_APP_ID}),
            (False, "test_proof_head_sha_mismatch"),
        )

    def test_refuses_missing_format_only_untrusted_mismatch_bool_and_duplicate(self) -> None:
        good = format_test_proof_marker(head_sha=HEAD, collected=10, passed=10, failed=0, errors=0, skipped=0)
        mismatch = format_test_proof_marker(head_sha=HEAD, collected=10, passed=9, failed=0, errors=0, skipped=0)
        failed = format_test_proof_marker(head_sha=HEAD, collected=10, passed=9, failed=1, errors=0, skipped=0)
        bool_payload = (
            '<!-- sov-test-proof: {"v":1,"head_sha":"' + HEAD + '",'
            '"collected":true,"passed":1,"failed":0,"errors":0,"skipped":0} -->'
        )
        cases = [
            ("format_only_no_marker", [_check("ruff ok")], "test_proof_invalid_payload"),
            ("untrusted_app", [_check(good, app_id=99999)], "test_proof_missing_or_untrusted"),
            ("count_mismatch", [_check(mismatch)], "test_proof_count_mismatch"),
            ("failures_present", [_check(failed)], "test_proof_failures_present"),
            ("bool_as_int", [_check(bool_payload)], "test_proof_invalid_payload"),
            ("duplicate_markers", [_check(f"{good}\n{good}")], "test_proof_invalid_payload"),
            ("older_green_latest_empty", [_check(good, cid=1), _check("no tests", cid=2)], "test_proof_invalid_payload"),
        ]
        for label, runs, expected in cases:
            with self.subTest(label=label):
                self.assertEqual(
                    verify_test_proof(runs, head_sha=HEAD, check_name="test", allowed_app_ids={GITHUB_ACTIONS_APP_ID}),
                    (False, expected),
                )

    def test_junit_xml_parser_and_ship_pr_blocks_before_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            xml_path = Path(td) / "junit.xml"
            xml_path.write_text(
                '<testsuites><testsuite tests="227" failures="0" errors="0" skipped="11"/></testsuites>',
                encoding="utf-8",
            )
            proof = parse_junit_xml_to_proof(xml_path, head_sha=HEAD)
            self.assertEqual(
                proof,
                {"v": 1, "head_sha": HEAD, "collected": 227, "passed": 216, "failed": 0, "errors": 0, "skipped": 11},
            )
            enrolled = {"owner": "sovereignworks", "external_product_repos": ["demo"]}
            req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}
            bad_proof = format_test_proof_marker(head_sha=OLDER, collected=5, passed=5, failed=0, errors=0, skipped=0)
            gh = _StubGH(HEAD, [_check(bad_proof), _check("ok", name="sov-qa/review", app_id=6105695)])
            res = ship_pr(
                repo_slug="sovereignworks/demo",
                pr_number=1,
                enrolled=enrolled,
                gh=gh,  # type: ignore[arg-type]
                mirror_dir=td,
                required_checks=req,
                test_proof_check="test",
            )
            self.assertFalse(gh.merged)
            self.assertEqual(res["ok"], False)
            self.assertEqual(res["reason"], "test_proof_failed")
            self.assertEqual(res["detail"], "test_proof_head_sha_mismatch")
            self.assertEqual(json.loads(bad_proof.split(": ", 1)[1].rsplit(" -->", 1)[0])["head_sha"], OLDER)
