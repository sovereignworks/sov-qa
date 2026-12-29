"""Unit & ship_pr integration tests for artifact-backed exact-SHA test-proof gate."""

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
)

HEAD = "f63be6bbea67034237b9c7065d51a7a51b1b0b6a"
BASE = "22d36509851c6ea54239ec912d2bad97931141f1"
MERGE_SHA = "a" * 40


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

    def __init__(self, head_sha: str, base_sha: str, checks_by_sha: dict[str, list[dict]]) -> None:
        self._head = head_sha
        self._base = base_sha
        self._checks = checks_by_sha
        self.merged = False

    def get_pr(self, _owner: str, _repo: str, _num: int) -> dict:
        return {"head": {"sha": self._head}, "base": {"sha": self._base}, "body": "", "merged": False}

    def list_pr_files(self, _owner: str, _repo: str, _num: int) -> list[str]:
        return ["sov_workflow/runtime.py"]

    def list_check_runs(self, _owner: str, _repo: str, sha: str) -> list[dict]:
        return self._checks.get(sha, [])

    def merge_pr(self, *_a, **_kw) -> dict:
        self.merged = True
        return {"merged": True, "sha": MERGE_SHA}


class TestProofGateTests(unittest.TestCase):
    def _run_ship(
        self, *, head_proof_or_err, base_proof_or_err=None, base_has_check: bool = True,
        allow_missing_base: bool = False, head_app_id: int = GITHUB_ACTIONS_APP_ID,
    ) -> tuple[dict, _StubGH]:
        checks: dict[str, list[dict]] = {
            HEAD: [_check(run_id=200, app_id=head_app_id), _check(name="sov-qa/review", app_id=6105695)],
        }
        if base_has_check:
            checks[BASE] = [_check(run_id=100)]
        gh = _StubGH(HEAD, BASE, checks)
        enrolled = {"owner": "sovereignworks", "external_product_repos": ["demo"]}
        req = {"test": {GITHUB_ACTIONS_APP_ID}, "sov-qa/review": {6105695}}

        def _loader(rid: int, sha: str) -> dict:
            target = base_proof_or_err if rid == 100 else head_proof_or_err
            if isinstance(target, Exception):
                raise target
            if callable(target):
                return target(sha)
            return target

        res = ship_pr(
            repo_slug="sovereignworks/demo", pr_number=1, enrolled=enrolled, gh=gh,  # type: ignore[arg-type]
            mirror_dir=".", required_checks=req, test_proof_check="test",
            test_proof_loader=_loader, allow_missing_base_proof=allow_missing_base,
            deploy_config_override={"environment": "uat", "deploy_cmd": ["true"], "smoke_cmd": ["true"], "deploy_timeout_s": 5.0, "smoke_timeout_s": 5.0},
        )
        return res, gh

    def test_ship_pr_fetches_base_proof_and_blocks_all_bad_cases_before_merge(self) -> None:
        base = _proof(BASE)
        cases = [
            ("zero_collected", _proof(collected=0, passed=0, skipped=0), "test_proof_no_tests_collected"),
            ("all_skipped", _proof(collected=11, passed=0, skipped=11), "test_proof_all_tests_skipped"),
            ("older_head_sha", _proof(BASE), "test_proof_head_sha_mismatch"),
            ("hand_typed_1_of_1", _proof(collected=1, passed=1, skipped=0), "test_proof_collected_dropped"),
            ("226_of_227_skipped", _proof(collected=227, passed=1, skipped=226), "test_proof_passed_dropped"),
            ("failures_present", _proof(collected=227, passed=215, failed=1, skipped=11), "test_proof_failures_present"),
            ("count_mismatch", _proof(collected=227, passed=200, skipped=11), "test_proof_count_mismatch"),
            ("missing_artifact", ValueError("test_proof_artifact_missing_or_ambiguous"), "test_proof_artifact_missing_or_ambiguous"),
            ("corrupt_artifact", ValueError("test_proof_artifact_invalid"), "test_proof_artifact_invalid"),
        ]
        for label, head_val, expected in cases:
            with self.subTest(label=label):
                res, gh = self._run_ship(head_proof_or_err=head_val, base_proof_or_err=base)
                self.assertFalse(gh.merged)
                self.assertEqual((res["ok"], res["reason"], res["detail"]), (False, "test_proof_failed", expected))

        # Untrusted head App ID refused before merge.
        res_untrusted, gh_u = self._run_ship(head_proof_or_err=_proof(HEAD), base_proof_or_err=base, head_app_id=99999)
        self.assertFalse(gh_u.merged)
        self.assertEqual(res_untrusted["reason"], "required_checks_failed")

        # Missing base proof fails closed unless explicit first-time bootstrap is set.
        res_no_base, gh_nb = self._run_ship(head_proof_or_err=_proof(HEAD), base_has_check=False)
        self.assertFalse(gh_nb.merged)
        self.assertEqual((res_no_base["reason"], res_no_base["detail"]), ("test_proof_failed", "test_proof_base_missing"))

        # Explicit bootstrap passes the proof gate and merges when head proof is valid.
        res_boot, gh_boot = self._run_ship(head_proof_or_err=_proof(HEAD), base_has_check=False, allow_missing_base=True)
        self.assertTrue(gh_boot.merged)
        self.assertTrue(res_boot["ok"])

        # Normal run with base proof automatically fetched from pr.base.sha passes and merges.
        res_ok, gh_ok = self._run_ship(head_proof_or_err=_proof(HEAD), base_proof_or_err=base)
        self.assertTrue(gh_ok.merged)
        self.assertTrue(res_ok["ok"])

    def test_corrupt_zip_broken_xml_and_inflated_testsuite_attr_return_clean_refusal_codes(self) -> None:
        # Non-zip bytes -> ValueError("test_proof_artifact_invalid") (never raw BadZipFile)
        with self.assertRaisesRegex(ValueError, "^test_proof_artifact_invalid$"):
            extract_junit_xml_from_zip(b"not a zip file at all", head_sha=HEAD)

        # Broken XML bytes -> ValueError("test_proof_artifact_invalid") (never raw ParseError)
        with self.assertRaisesRegex(ValueError, "^test_proof_artifact_invalid$"):
            extract_junit_xml_from_zip(_zip_xml("<testsuites><unclosed"), head_sha=HEAD)

        # Missing <testsuite> -> ValueError("test_proof_artifact_invalid")
        with self.assertRaisesRegex(ValueError, "^test_proof_artifact_invalid$"):
            extract_junit_xml_from_zip(_zip_xml("<wrongroot/>"), head_sha=HEAD)

        # Inflated testsuite/@tests (pytest 9 subTests / spoofing) counts real <testcase> elements only.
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
