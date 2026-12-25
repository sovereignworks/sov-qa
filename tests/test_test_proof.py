"""Unit tests for artifact-backed exact-SHA test-proof gate (sov_qa.test_proof)."""

from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from sov_qa.ship import GITHUB_ACTIONS_APP_ID, ship_pr
from sov_qa.test_proof import (
    PROOF_XML_NAME,
    extract_junit_xml_from_zip,
    parse_junit_xml_to_proof,
    validate_test_proof,
    verify_test_proof,
)

HEAD = "f63be6bbea67034237b9c7065d51a7a51b1b0b6a"
OLDER = "22d36509851c6ea54239ec912d2bad97931141f1"


def _check(
    *, cid: int = 10, run_id: int = 51815101659, app_id: int = GITHUB_ACTIONS_APP_ID,
    name: str = "test", conclusion: str = "success",
) -> dict:
    return {
        "id": cid,
        "name": name,
        "app_id": app_id,
        "status": "completed",
        "conclusion": conclusion,
        "details_url": f"https://github.com/sovereignworks/sov-workflow/actions/runs/{run_id}/job/{cid}",
        "output": {"summary": "", "text": ""},  # matches real GitHub Actions!
    }


def _proof(sha: str = HEAD, *, collected: int = 227, passed: int = 216, failed: int = 0, errors: int = 0, skipped: int = 11) -> dict:
    return {"v": 1, "head_sha": sha, "collected": collected, "passed": passed, "failed": failed, "errors": errors, "skipped": skipped}


def _zip_xml(xml_text: str, *, name: str = PROOF_XML_NAME) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, xml_text)
    return buf.getvalue()


class _StubGH:
    token = "unused"
    api_base = "https://api.github.com"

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
    def test_empty_summary_real_actions_check_passes_via_artifact(self) -> None:
        base = _proof(OLDER)
        ok, reason = verify_test_proof(
            [_check()],
            head_sha=HEAD,
            check_name="test",
            allowed_app_ids={GITHUB_ACTIONS_APP_ID},
            artifact_proof_loader=lambda _rid, sha: _proof(sha),
            base_proof=base,
        )
        self.assertEqual((ok, reason), (True, "ok"))

    def test_three_hq_refusals_plus_anti_gaming_base_floor(self) -> None:
        base = _proof(OLDER)
        cases = [
            ("zero_collected", _proof(collected=0, passed=0, skipped=0), base, "test_proof_no_tests_collected"),
            ("all_skipped", _proof(collected=11, passed=0, skipped=11), base, "test_proof_all_tests_skipped"),
            ("older_head_sha", _proof(OLDER), base, "test_proof_head_sha_mismatch"),
            ("hand_typed_1_of_1", _proof(collected=1, passed=1, skipped=0), base, "test_proof_collected_dropped"),
            ("226_of_227_skipped", _proof(collected=227, passed=1, skipped=226), base, "test_proof_passed_dropped"),
            ("failures_present", _proof(collected=227, passed=215, failed=1, skipped=11), base, "test_proof_failures_present"),
            ("count_mismatch", _proof(collected=227, passed=200, skipped=11), base, "test_proof_count_mismatch"),
        ]
        for label, head_proof, bp, expected in cases:
            with self.subTest(label=label):
                self.assertEqual(
                    validate_test_proof(head_proof, expected_head_sha=HEAD, base_proof=bp),
                    (False, expected),
                )

    def test_zip_and_xml_hardening_and_untrusted_check_refusal(self) -> None:
        # Must count real <testcase> elements, not inflated testsuite/@tests (pytest 9 subTests / spoofing).
        inflated_xml = (
            '<testsuites><testsuite tests="692" failures="0" errors="0" skipped="1">'
            '<testcase name="a"/><testcase name="b"/><testcase name="c"><skipped/></testcase>'
            '</testsuite></testsuites>'
        )
        self.assertEqual(
            extract_junit_xml_from_zip(_zip_xml(inflated_xml), head_sha=HEAD),
            _proof(HEAD, collected=3, passed=2, skipped=1),
        )

        dtd_zip = _zip_xml('<!DOCTYPE foo [<!ENTITY xxe "bad">]><testsuite tests="1"><testcase name="a"/></testsuite>')
        with self.assertRaisesRegex(ValueError, "forbidden_dtd_or_entity"):
            extract_junit_xml_from_zip(dtd_zip, head_sha=HEAD)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / PROOF_XML_NAME
            p.write_text('<testsuite tests="1"><testcase name="a"/></testsuite>', encoding="utf-8")
            self.assertEqual(parse_junit_xml_to_proof(p, head_sha=HEAD)["passed"], 1)

        # Untrusted App ID and missing run_id fail closed without calling loader.
        self.assertEqual(
            verify_test_proof(
                [_check(app_id=99999)], head_sha=HEAD, check_name="test",
                allowed_app_ids={GITHUB_ACTIONS_APP_ID},
                artifact_proof_loader=lambda *_: (_ for _ in ()).throw(AssertionError("must not call")),
            ),
            (False, "test_proof_missing_or_untrusted"),
        )
        # Missing artifact fails closed in ship_pr before merge_pr.
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["demo"]}
        req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}
        gh = _StubGH(HEAD, [_check(), _check(name="sov-qa/review", app_id=6105695)])

        def _missing(_rid, _sha):
            raise ValueError("test_proof_artifact_missing_or_ambiguous")

        res = ship_pr(
            repo_slug="sovereignworks/demo", pr_number=1, enrolled=enrolled, gh=gh,  # type: ignore[arg-type]
            mirror_dir=".", required_checks=req, test_proof_check="test",
            base_test_proof=_proof(OLDER), test_proof_loader=_missing,
        )
        self.assertFalse(gh.merged)
        self.assertEqual((res["ok"], res["reason"], res["detail"]), (False, "test_proof_failed", "test_proof_artifact_missing_or_ambiguous"))
