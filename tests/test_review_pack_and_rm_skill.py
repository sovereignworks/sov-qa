"""Attack and contract tests for the review pack, RM skill runner, and replay."""

from __future__ import annotations

import copy
import inspect
import io
import json
import os
import shutil
import tempfile
import unittest
import unittest.mock
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import sov_qa.review_pack_validator as review_pack_validator_module
import sov_qa.rm_replay as rm_replay_module
import sov_qa.rm_skill_runner as rm_skill_runner_module
from sov_qa.review_pack_validator import (
    load_review_pack,
    valid_rule_ids,
    validate_review_pack,
    validate_verdict,
)
from sov_qa.rm_replay import run_replay, score_case_result
from sov_qa.rm_skill_runner import (
    ReviewSkillError,
    call_sov_agent,
    classify_files,
    extract_json_object,
    normalize_call_id,
    normalize_repo_path,
    review_with_skill,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_DIR = REPO_ROOT / "review_pack"
HEAD_SHA = "a" * 40
BASE_SHA = "b" * 40
OTHER_SHA = "f" * 40
BROKER_CALL_ID = "1" * 32
BROKER_FAMILY = "broker-family"
AUTHOR_FAMILY = "author-family"
SAMPLE_CALLER_VALUE = "caller-fixture-7f3a9c1"


def setUpModule():
    os.chdir(REPO_ROOT)


def _ci(head_sha=HEAD_SHA, conclusion="success", repo="sov-qa"):
    return {
        "run_url": f"https://github.com/sovereignworks/{repo}/actions/runs/123456",
        "run_head_sha": head_sha,
        "conclusion": conclusion,
        "gate_stage": "red_green_gate",
    }


def _finding(rule, blocking, waits_on=None):
    finding = {
        "id": "F1",
        "blocking": blocking,
        "rule": rule,
        "where": "src/app.py:1",
        "what": "the claimed behaviour is not supported by the evidence",
        "fix": "address the finding and resubmit with evidence",
    }
    if waits_on is not None:
        finding["waits_on"] = waits_on
    return finding


def _base_verdict():
    return {
        "schema_version": 1,
        "repo": "sov-qa",
        "pr": 42,
        "head_sha": HEAD_SHA,
        "base_sha": BASE_SHA,
        "class": "product",
        "verdict": "GO",
        "scope": "pr",
        "reviewer": {
            "family": BROKER_FAMILY,
            "model": "stub-model",
            "call_id": BROKER_CALL_ID,
            "author_family": AUTHOR_FAMILY,
        },
        "evidence": {"ci": _ci()},
        "findings": [],
    }


def _rework_verdict():
    verdict = _base_verdict()
    verdict["verdict"] = "REWORK"
    verdict["findings"] = [_finding("E1", True)]
    return verdict


def _skip_verdict():
    verdict = _base_verdict()
    verdict["verdict"] = "SKIP_UNVERIFIED"
    verdict["evidence"] = {}
    verdict["findings"] = [_finding("E1", True)]
    return verdict


def _hold_verdict():
    verdict = _base_verdict()
    verdict["verdict"] = "HOLD"
    verdict["findings"] = [_finding("E1", False, waits_on="mark: pending decision")]
    return verdict


def _post_merge_verdict():
    verdict = _rework_verdict()
    verdict["scope"] = "post_merge"
    verdict["merged_by"] = "mark"
    verdict["evidence"] = {
        "ci": _ci(),
        "live_smoke": {
            "instance": "helm-1",
            "source_sha": HEAD_SHA,
            "calls": [{"lane": "main", "call_id": "9" * 32, "pass": False}],
        },
    }
    return verdict


def _other_rule(pack):
    others = sorted(valid_rule_ids(pack) - {"E1"})
    return others[0]


def _write_json(path, value):
    with path.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True)


def _read_json(path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _load_helper(name):
    for module in (rm_skill_runner_module, rm_replay_module, review_pack_validator_module):
        candidate = getattr(module, name, None)
        if callable(candidate):
            return candidate
    raise AssertionError("missing helper: " + name)


def _select_replay_case(pack):
    cases = [case for case in pack.get("cases", []) if isinstance(case, dict)]

    def _expected(case):
        expected = case.get("expected")
        return expected if isinstance(expected, dict) else {}

    def _has_replay_fields(case):
        review_input = case.get("input")
        review_input = review_input if isinstance(review_input, dict) else {}
        return all(
            case.get(key) or review_input.get(key)
            for key in ("repo", "pr", "head_sha", "class")
        )

    def _enrich(case):
        expected = _expected(case)
        selected = dict(case)
        if "verdict" not in selected and expected.get("verdict") is not None:
            selected["verdict"] = expected.get("verdict")
        if "blocking_rules" not in selected and expected.get("blocking_rules") is not None:
            selected["blocking_rules"] = expected.get("blocking_rules")
        return selected

    for case in cases:
        if case.get("id") == "c06-verified-claim-red-in-ci" and _expected(case).get("verdict") == "REWORK":
            return _enrich(case)
    for case in cases:
        if case.get("id") == "c06-verified-claim-red-in-ci" and _has_replay_fields(case):
            return _enrich(case)
    for case in cases:
        if _expected(case).get("verdict") == "REWORK" and _has_replay_fields(case):
            return _enrich(case)
    for case in cases:
        if _expected(case).get("verdict") == "REWORK":
            return _enrich(case)
    if cases:
        return _enrich(cases[0])
    return None


def _verdict_for_case(review_input, expected, wrong=False):
    expected_verdict = expected.get("verdict")
    if expected_verdict is None and isinstance(expected.get("expected"), dict):
        expected_verdict = expected["expected"].get("verdict")
    outcome = expected_verdict
    if wrong:
        outcome = "REWORK" if expected_verdict == "GO" else "GO"
    head = review_input.get("head_sha") if isinstance(review_input.get("head_sha"), str) else HEAD_SHA
    base = review_input.get("base_sha") if isinstance(review_input.get("base_sha"), str) else BASE_SHA
    verdict = {
        "schema_version": 1,
        "repo": review_input.get("repo") if isinstance(review_input.get("repo"), str) else "sov-qa",
        "pr": review_input.get("pr") if isinstance(review_input.get("pr"), int) else 42,
        "head_sha": head,
        "base_sha": base,
        "class": review_input.get("class") if isinstance(review_input.get("class"), str) else "product",
        "verdict": outcome,
        "scope": review_input.get("scope") if isinstance(review_input.get("scope"), str) else "pr",
        "reviewer": {
            "family": "placeholder-family",
            "model": "stub-model",
            "call_id": "0" * 32,
            "author_family": "placeholder-author",
        },
        "evidence": {},
        "findings": [],
    }
    if outcome == "REWORK":
        rules = list(expected.get("blocking_rules") or []) if not wrong else ["E1"]
        if not rules and isinstance(expected.get("expected"), dict):
            rules = list(expected["expected"].get("blocking_rules") or []) if not wrong else ["E1"]
        if not rules:
            rules = ["E1"]
        verdict["findings"] = [_finding(rule, True) for rule in rules]
    elif outcome == "SKIP_UNVERIFIED":
        verdict["findings"] = [_finding("E1", True)]
    elif outcome == "HOLD":
        verdict["findings"] = [_finding("E1", False, waits_on="mark: pending decision")]
    evidence = {}
    if outcome != "SKIP_UNVERIFIED" and ("ci" in review_input or outcome in ("GO", "REWORK")):
        ci = (review_input.get("ci") or _ci(head_sha=head, conclusion="failure", repo=verdict["repo"])) if outcome in ("GO", "REWORK") else review_input.get("ci")
        evidence["ci"] = copy.deepcopy(ci) if isinstance(ci, dict) else _ci(head, repo=verdict["repo"])
    scope = verdict["scope"]
    if scope == "post_merge":
        verdict["merged_by"] = "mark"
        smoke = review_input.get("live_smoke")
        if isinstance(smoke, dict):
            evidence["live_smoke"] = copy.deepcopy(smoke)
        else:
            evidence["live_smoke"] = {
                "instance": "helm-1",
                "source_sha": head,
                "calls": [{"lane": "main", "call_id": "9" * 32, "pass": False}],
            }
    verdict["evidence"] = evidence
    return verdict


class _StubResponse:
    def __init__(self, body, url):
        self.status = 200
        self._body = body
        self._url = url

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        self._body = self._body

    def getcode(self):
        return self.status

    def geturl(self):
        return self._url

    def read(self, size=-1):
        return self._body


class _StubBroker:
    def __init__(self, responses):
        self._responses = list(responses)
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        body = self._responses.pop(0)
        raw = json.dumps(body).encode("utf-8")
        return _StubResponse(raw, request.full_url)


class _FailingOpener:
    def __init__(self, exc):
        self._exc = exc
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        raise self._exc


class _ReplayBroker:
    def __init__(self, expected, wrong=False):
        self._expected = expected
        self._wrong = wrong
        self.requests = []
        self.prompts = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        payload = json.loads(request.data.decode("utf-8"))
        prompt = payload.get("input") or payload.get("prompt") or ""
        self.prompts.append(prompt if isinstance(prompt, str) else json.dumps(prompt, sort_keys=True))
        if isinstance(prompt, dict):
            review_input = prompt
        elif "\nREVIEW_INPUT\n" in prompt:
            review_input = json.loads(prompt.rsplit("\nREVIEW_INPUT\n", 1)[1])
        else:
            review_input = json.loads(prompt)
        verdict = _verdict_for_case(review_input, self._expected, wrong=self._wrong)
        if "schema_version" in payload:
            body = {
                "id": "c_" + "7" * 32,
                "state": "done",
                "selected": {"model_family": BROKER_FAMILY},
                "result": {"text": json.dumps(verdict)},
            }
        else:
            body = {
                "id": "c_" + "7" * 32,
                "family": BROKER_FAMILY,
                "state": "done",
                "answer": json.dumps(verdict),
            }
        return _StubResponse(json.dumps(body).encode("utf-8"), request.full_url)


def _done_body(answer_text, family=BROKER_FAMILY, call_id="c_" + BROKER_CALL_ID):
    body = {"id": call_id, "state": "done", "answer": answer_text}
    if family is not None:
        body["family"] = family
    return body


class ReviewPackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = load_review_pack(PACK_DIR)

    def test_real_pack_validates_clean_and_cases_reference_known_rules(self):
        self.assertEqual(validate_review_pack("review_pack"), [])
        self.assertEqual(validate_review_pack(PACK_DIR), [])
        cases = self.pack["cases"]
        self.assertGreaterEqual(len(cases), 23)
        case_files = sorted((PACK_DIR / "cases").glob("*.json"))
        self.assertGreaterEqual(len(case_files), 23)
        self.assertEqual(len(cases), len(case_files))
        known = valid_rule_ids(self.pack)
        self.assertIn("E1", known)
        for case in cases:
            self.assertIsInstance(case["id"], str)
            self.assertTrue(case["id"].strip())
            for rule in case["expected"]["blocking_rules"]:
                self.assertIn(rule, known)

    def test_tampered_pack_unknown_rule_id_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pack"
            shutil.copytree(PACK_DIR, target)
            case_path = sorted((target / "cases").glob("*.json"))[0]
            case = _read_json(case_path)
            case["expected"]["blocking_rules"] = ["UNKNOWN-RULE-999"]
            _write_json(case_path, case)
            self.assertNotEqual(validate_review_pack(target), [])

    def test_tampered_pack_missing_class_bar_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pack"
            shutil.copytree(PACK_DIR, target)
            classes_path = target / "classes.json"
            classes = _read_json(classes_path)
            used_bar = classes["classes"]["gate"]["bar"][0]
            del classes["bars"][used_bar]
            _write_json(classes_path, classes)
            self.assertNotEqual(validate_review_pack(target), [])

    def test_tampered_pack_bad_verdict_enum_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pack"
            shutil.copytree(PACK_DIR, target)
            case_path = sorted((target / "cases").glob("*.json"))[0]
            case = _read_json(case_path)
            case["expected"]["verdict"] = "MAYBE"
            _write_json(case_path, case)
            self.assertNotEqual(validate_review_pack(target), [])


class ValidateVerdictTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = load_review_pack(PACK_DIR)
        cls.other_rule = _other_rule(cls.pack)

    def test_valid_go(self):
        self.assertEqual(validate_verdict(_base_verdict(), self.pack), [])

    def test_valid_rework(self):
        self.assertEqual(validate_verdict(_rework_verdict(), self.pack), [])

    def test_valid_skip_unverified(self):
        self.assertEqual(validate_verdict(_skip_verdict(), self.pack), [])

    def test_valid_hold(self):
        self.assertEqual(validate_verdict(_hold_verdict(), self.pack), [])

    def test_valid_post_merge_rework(self):
        self.assertEqual(validate_verdict(_post_merge_verdict(), self.pack), [])

    def test_go_with_blocking_finding_rejected(self):
        verdict = _base_verdict()
        verdict["findings"] = [_finding("E1", True)]
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_go_with_failed_ci_rejected(self):
        verdict = _base_verdict()
        verdict["evidence"]["ci"]["conclusion"] = "failure"
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_rework_without_blocking_finding_rejected(self):
        verdict = _rework_verdict()
        verdict["findings"] = [_finding("E1", False)]
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_skip_unverified_with_ci_rejected(self):
        verdict = _skip_verdict()
        verdict["evidence"] = {"ci": _ci()}
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_skip_unverified_without_e1_rejected(self):
        verdict = _skip_verdict()
        verdict["findings"] = [_finding(self.other_rule, True)]
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_hold_without_waits_on_rejected(self):
        verdict = _hold_verdict()
        verdict["findings"] = [_finding("E1", False)]
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_post_merge_go_rejected(self):
        verdict = _post_merge_verdict()
        verdict["verdict"] = "GO"
        verdict["findings"] = []
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_post_merge_passing_only_live_smoke_rejected(self):
        verdict = _post_merge_verdict()
        verdict["evidence"]["live_smoke"]["calls"] = [
            {"lane": "main", "call_id": "9" * 32, "pass": True}
        ]
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_run_head_sha_mismatch_rejected(self):
        verdict = _base_verdict()
        verdict["evidence"]["ci"]["run_head_sha"] = OTHER_SHA
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_same_family_reviewer_on_go_rejected(self):
        verdict = _base_verdict()
        verdict["reviewer"]["author_family"] = BROKER_FAMILY
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_same_family_reviewer_on_gate_and_security_rejected(self):
        for category in ("gate", "security"):
            verdict = _rework_verdict()
            verdict["class"] = category
            verdict["reviewer"]["author_family"] = BROKER_FAMILY
            self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_unknown_rule_id_in_findings_rejected(self):
        verdict = _rework_verdict()
        verdict["findings"] = [_finding("UNKNOWN-RULE-999", True)]
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_bad_39_char_sha_rejected(self):
        verdict = _base_verdict()
        verdict["head_sha"] = "a" * 39
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_unknown_top_level_key_rejected(self):
        verdict = _base_verdict()
        verdict["surprise"] = True
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_missing_finding_fix_rejected(self):
        verdict = _rework_verdict()
        del verdict["findings"][0]["fix"]
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_blank_author_family_rejected_for_go_gate_security(self):
        for author in ("", "   ", ","):
            with self.subTest(author=repr(author)):
                verdict = _base_verdict()
                verdict["reviewer"]["author_family"] = author
                errors = validate_verdict(verdict, self.pack)
                self.assertNotEqual(errors, [])
                self.assertTrue(any("author_family" in item for item in errors))
                for category in ("gate", "security"):
                    gated = _rework_verdict()
                    gated["class"] = category
                    gated["reviewer"]["author_family"] = author
                    self.assertNotEqual(validate_verdict(gated, self.pack), [])

    def test_trailing_comma_author_still_same_family_blocked(self):
        verdict = _base_verdict()
        verdict["reviewer"]["author_family"] = "openai,"
        verdict["reviewer"]["family"] = "openai"
        self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_run_url_unanchored_and_wrong_repo_rejected(self):
        bad_urls = (
            "https://github.com/sovereignworks/sov-qa/actions/runs/1@evil.example",
            "https://github.com/sovereignworks/sov-qa/actions/runs/123456\n",
            "https://github.com/sovereignworks/sov-agent/actions/runs/123456",
            "https://github.com/sovereignworks/sov-qa/actions/runs/123456/extra",
        )
        for url in bad_urls:
            with self.subTest(url=url):
                verdict = _base_verdict()
                verdict["evidence"]["ci"]["run_url"] = url
                errors = validate_verdict(verdict, self.pack)
                self.assertTrue(any("run_url" in item for item in errors))

    def test_run_url_job_suffix_accepted(self):
        verdict = _base_verdict()
        verdict["evidence"]["ci"]["run_url"] = (
            "https://github.com/sovereignworks/sov-qa/actions/runs/123456/job/789"
        )
        self.assertEqual(validate_verdict(verdict, self.pack), [])

    def test_whitespace_only_finding_fields_rejected(self):
        for field in ("id", "where", "what", "fix"):
            with self.subTest(field=field):
                verdict = _rework_verdict()
                verdict["findings"][0][field] = "   "
                self.assertNotEqual(validate_verdict(verdict, self.pack), [])

    def test_post_merge_live_smoke_source_sha_bound_to_head(self):
        verdict = _post_merge_verdict()
        verdict["evidence"]["live_smoke"]["source_sha"] = OTHER_SHA
        errors = validate_verdict(verdict, self.pack)
        self.assertTrue(any("live_smoke.source_sha" in item for item in errors))


class PathAndClassifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = load_review_pack(PACK_DIR)

    def test_normalize_strips_leading_dot_slash(self):
        self.assertEqual(normalize_repo_path("./sov_qa/a.py"), "sov_qa/a.py")

    def test_gate_paths(self):
        for path in (
            "boot_check.py",
            ".github/workflows/ci.yml",
            "sov_qa/red_green_gate.py",
            "review_pack/classes.json",
        ):
            self.assertEqual(classify_files([path], self.pack), "gate")

    def test_security_paths(self):
        for path in ("vendor_sandbox.py", "preflight.py"):
            self.assertEqual(classify_files([path], self.pack), "security")

    def test_broker_core_paths(self):
        for path in ("router.py", "server.py"):
            self.assertEqual(classify_files([path], self.pack), "broker-core")

    def test_tests_only_paths(self):
        files = ["tests/test_example.py", ".sov-qa/approved-behaviour-changes"]
        self.assertEqual(classify_files(files, self.pack), "tests-only")

    def test_docs_only_paths(self):
        self.assertEqual(classify_files(["README.md", "docs/guide.md"], self.pack), "docs")

    def test_strictest_wins_mix(self):
        self.assertEqual(classify_files(["docs/guide.md", "sov_qa/a.py"], self.pack), "gate")
        self.assertEqual(classify_files(["README.md", "src/app.py"], self.pack), "product")
        self.assertEqual(classify_files(["tests/test_a.py", "src/app.py"], self.pack), "product")

    def test_case_and_trailing_dot_bypass_still_gate(self):
        self.assertEqual(normalize_repo_path(".GITHUB/workflows/ci.yml."), ".github/workflows/ci.yml")
        self.assertEqual(classify_files([".GITHUB/workflows/ci.yml."], self.pack), "gate")

    def test_dot_slash_bypass_still_gate(self):
        self.assertEqual(classify_files(["./sov_qa/a.py"], self.pack), "gate")

    def test_invalid_paths_raise(self):
        for bad in ("a\\b.py", "../x", "/abs/path.py", "", "sov_qa/../a.py", "sov_qa//a.py"):
            with self.assertRaises(ReviewSkillError):
                normalize_repo_path(bad)

    def test_classify_empty_list_raises(self):
        with self.assertRaises(ReviewSkillError):
            classify_files([], self.pack)

    def test_leading_whitespace_still_escalates_to_gate(self):
        self.assertEqual(classify_files([" .github/workflows/ci.yml"], self.pack), "gate")
        self.assertEqual(classify_files([" boot_check.py"], self.pack), "gate")

    def test_allowlist_tricks_never_downgrade(self):
        for path in ("tests /prod.py", "teſts/prod.py", "script.md.", "script.md "):
            with self.subTest(path=path):
                result = classify_files([path], self.pack)
                self.assertNotIn(result, ("tests-only", "docs"))
                self.assertEqual(result, "product")


class CallIdAndJsonTests(unittest.TestCase):
    def test_normalize_call_id_strips_prefix(self):
        self.assertEqual(normalize_call_id("c_" + "a" * 32), "a" * 32)
        self.assertEqual(normalize_call_id("a" * 32), "a" * 32)

    def test_normalize_call_id_rejects_non_32_hex(self):
        for bad in ("xyz", "a" * 31, "a" * 33, "A" * 32, "g" * 32, ""):
            with self.assertRaises(ReviewSkillError):
                normalize_call_id(bad)

    def test_extract_json_object_raw(self):
        self.assertEqual(extract_json_object('{"a": 1}'), {"a": 1})

    def test_extract_json_object_fenced(self):
        fence = chr(96) * 3
        text = fence + "json\n" + '{"x": 2}' + "\n" + fence
        self.assertEqual(extract_json_object(text), {"x": 2})

    def test_extract_json_object_rejects_non_dict_and_invalid(self):
        for bad in ("[1, 2, 3]", '"text"', "not json", '{"a": }', ""):
            with self.assertRaises(ReviewSkillError):
                extract_json_object(bad)

    def test_strict_json_loads_rejects_duplicate_keys_and_nan(self):
        strict_loads = _load_helper("strict_json_loads")
        for bad in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
            with self.subTest(bad=bad):
                with self.assertRaises((ReviewSkillError, ValueError)):
                    strict_loads(bad)
        self.assertEqual(strict_loads('{"a": 1}'), {"a": 1})


class TokenFileTests(unittest.TestCase):
    def _reader(self):
        return _load_helper("_read_token_file")

    def _write_fixture_file(self, directory, data, mode=0o400):
        path = Path(directory) / "token"
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="ascii")
        path.chmod(mode)
        return path

    def test_read_token_file_accepts_owner_only(self):
        reader = self._reader()
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_fixture_file(tmp, SAMPLE_CALLER_VALUE + "\n", 0o400)
            self.assertEqual(reader(str(path)), SAMPLE_CALLER_VALUE)

    def test_read_token_file_rejects_group_and_world_readable(self):
        reader = self._reader()
        for mode in (0o440, 0o640, 0o644, 0o777):
            with self.subTest(mode=oct(mode)):
                with tempfile.TemporaryDirectory() as tmp:
                    path = self._write_fixture_file(tmp, SAMPLE_CALLER_VALUE + "\n", mode)
                    with self.assertRaises((ReviewSkillError, ValueError, OSError)):
                        reader(path)

    def test_read_token_file_rejects_symlink(self):
        reader = self._reader()
        with tempfile.TemporaryDirectory() as tmp:
            target = self._write_fixture_file(tmp, SAMPLE_CALLER_VALUE + "\n", 0o400)
            link = Path(tmp) / "token-link"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symlink unavailable")
            with self.assertRaises((ReviewSkillError, ValueError, OSError)):
                reader(str(link))

    def test_read_token_file_rejects_non_ascii(self):
        reader = self._reader()
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_fixture_file(tmp, ("tok" + "é" + "n\n").encode("utf-8"), 0o400)
            with self.assertRaises((ReviewSkillError, ValueError, OSError)):
                reader(path)


class CallSovAgentTests(unittest.TestCase):
    def _model_answer(self, verdict=None):
        value = copy.deepcopy(verdict) if verdict is not None else _base_verdict()
        value["reviewer"] = {
            "family": "self-reported-family",
            "model": "stub-model",
            "call_id": "e" * 32,
            "author_family": "self-reported-author",
        }
        return json.dumps(value)

    def _context(self):
        return {
            "repo": "sov-qa",
            "pr": 42,
            "head_sha": HEAD_SHA,
            "base_sha": BASE_SHA,
            "class": "product",
            "author_family": AUTHOR_FAMILY,
            "input": "review this change",
            "files": ["src/app.py"],
            "ci": _ci(),
        }

    def _assert_code(self, code, func, *args, **kwargs):
        with self.assertRaises(ReviewSkillError) as caught:
            func(*args, **kwargs)
        self.assertEqual(str(caught.exception), code)
        self.assertNotIn(SAMPLE_CALLER_VALUE, str(caught.exception))

    def test_call_sov_agent_returns_broker_identity(self):
        broker = _StubBroker([_done_body(self._model_answer())])
        call_id, family, answer = call_sov_agent(
            "https://broker.example", "unit-test-token", "prompt",
            opener=broker, poll_interval_s=0.01, timeout_s=5.0,
        )
        self.assertEqual(call_id, BROKER_CALL_ID)
        self.assertEqual(family, BROKER_FAMILY)
        self.assertEqual(json.loads(answer)["reviewer"]["family"], "self-reported-family")
        self.assertEqual(len(broker.requests), 1)
        self.assertEqual(broker.requests[0].get_method(), "POST")

    def test_review_with_skill_overwrites_model_self_report(self):
        broker = _StubBroker([_done_body(self._model_answer())])
        verdict = review_with_skill(
            self._context(), pack_dir=PACK_DIR,
            base_url="https://broker.example", token="unit-test-token", opener=broker,
        )
        self.assertEqual(verdict["reviewer"]["call_id"], BROKER_CALL_ID)
        self.assertEqual(verdict["reviewer"]["family"], BROKER_FAMILY)
        self.assertEqual(verdict["reviewer"]["author_family"], AUTHOR_FAMILY)

    def test_same_family_response_fails_closed(self):
        broker = _StubBroker([_done_body(self._model_answer(), family=AUTHOR_FAMILY)])
        with self.assertRaises(ReviewSkillError):
            review_with_skill(
                self._context(), pack_dir=PACK_DIR,
                base_url="https://broker.example", token="unit-test-token", opener=broker,
            )

    def test_missing_family_fails_closed(self):
        broker = _StubBroker([_done_body(self._model_answer(), family=None)])
        with self.assertRaises(ReviewSkillError):
            call_sov_agent(
                "https://broker.example", "unit-test-token", "prompt",
                opener=broker, poll_interval_s=0.01, timeout_s=5.0,
            )

    def test_missing_family_in_review_fails_closed(self):
        broker = _StubBroker([_done_body(self._model_answer(), family=None)])
        with self.assertRaises(ReviewSkillError):
            review_with_skill(
                self._context(), pack_dir=PACK_DIR,
                base_url="https://broker.example", token="unit-test-token", opener=broker,
            )

    def test_invalid_urls_fail_closed_before_transport(self):
        for bad_url in (
            "ftp://broker.example",
            "https://" + "alice" + chr(58) + "secret" + chr(64) + "broker.example",
            "http://review.invalid",
            "http://review.invalid:8771",
        ):
            broker = _StubBroker([_done_body(self._model_answer())])
            with self.assertRaises(ReviewSkillError):
                call_sov_agent(
                    bad_url, "unit-test-token", "prompt",
                    opener=broker, poll_interval_s=0.01, timeout_s=5.0,
                )
            self.assertEqual(broker.requests, [])

    def test_loopback_http_and_remote_https_accepted(self):
        for good_url in ("http://127.0.0.1:8771", "http://localhost:8771", "https://review.invalid"):
            with self.subTest(url=good_url):
                broker = _StubBroker([_done_body(self._model_answer())])
                call_id, family, _answer = call_sov_agent(
                    good_url, "unit-test-token", "prompt",
                    opener=broker, poll_interval_s=0.01, timeout_s=5.0,
                )
                self.assertEqual((call_id, family), (BROKER_CALL_ID, BROKER_FAMILY))

    def test_base_url_helper_rejects_non_loopback_http(self):
        base_url = _load_helper("_base_url")
        with self.assertRaises(ReviewSkillError):
            base_url("http://review.invalid")
        self.assertTrue(base_url("http://127.0.0.1:8771"))
        self.assertTrue(base_url("https://review.invalid"))

    def test_polling_queued_then_done(self):
        queued = {"id": "c_" + "2" * 32, "family": BROKER_FAMILY, "state": "queued"}
        done = {
            "id": "c_" + "2" * 32,
            "family": BROKER_FAMILY,
            "state": "done",
            "answer": self._model_answer(),
        }
        broker = _StubBroker([queued, done])
        call_id, family, answer = call_sov_agent(
            "https://broker.example", "unit-test-token", "prompt",
            opener=broker, poll_interval_s=0.01, timeout_s=5.0,
        )
        self.assertEqual(call_id, "2" * 32)
        self.assertEqual(family, BROKER_FAMILY)
        self.assertEqual(json.loads(answer)["verdict"], "GO")
        self.assertEqual(len(broker.requests), 2)
        self.assertEqual(broker.requests[0].get_method(), "POST")
        self.assertEqual(broker.requests[1].get_method(), "GET")
        self.assertIn("/v1/calls/c_" + "2" * 32, broker.requests[1].full_url)

    def test_api_modes_request_shapes(self):
        broker_v1 = _StubBroker([_done_body(self._model_answer())])
        call_id, family, answer = call_sov_agent(
            "https://broker.example", "unit-test-token", "prompt",
            opener=broker_v1, poll_interval_s=0.01, timeout_s=5.0,
            api_mode="v1", exclude_families=(AUTHOR_FAMILY,),
        )
        self.assertEqual(call_id, BROKER_CALL_ID)
        self.assertEqual(family, BROKER_FAMILY)
        self.assertEqual(json.loads(answer)["verdict"], "GO")
        payload_v1 = json.loads(broker_v1.requests[0].data.decode("utf-8"))
        self.assertEqual(payload_v1.get("prompt"), "prompt")
        self.assertEqual(payload_v1.get("exclude_family"), AUTHOR_FAMILY)

        gen4_queued = {"id": "c_" + "4" * 32, "state": "queued"}
        gen4_done = {
            "id": "c_" + "4" * 32,
            "state": "done",
            "selected": {"model_family": BROKER_FAMILY},
            "result": {"text": self._model_answer()},
        }
        broker_gen4 = _StubBroker([gen4_queued, gen4_done])
        call_id, family, answer = call_sov_agent(
            "https://broker.example", "unit-test-token", "prompt",
            opener=broker_gen4, poll_interval_s=0.01, timeout_s=5.0,
            api_mode="gen4", exclude_families=(AUTHOR_FAMILY,),
        )
        self.assertEqual(call_id, "4" * 32)
        self.assertEqual(family, BROKER_FAMILY)
        self.assertEqual(json.loads(answer)["verdict"], "GO")
        payload_gen4 = json.loads(broker_gen4.requests[0].data.decode("utf-8"))
        self.assertEqual(payload_gen4["schema_version"], 1)
        self.assertTrue(type(payload_gen4["deadline_s"]) is int)
        self.assertEqual(len(broker_gen4.requests), 2)
        self.assertIn("/v1/calls/c_" + "4" * 32, broker_gen4.requests[1].full_url)

    def test_fallback_family_parameter_removed_everywhere(self):
        self.assertNotIn("fallback_family", inspect.signature(call_sov_agent).parameters)
        self.assertNotIn("fallback_family", inspect.signature(review_with_skill).parameters)
        self.assertNotIn("fallback_family", inspect.signature(run_replay).parameters)

    def test_family_selected_disagreement_raises_reviewer_family_changed(self):
        body = _done_body(self._model_answer())
        body["selected"] = {"model_family": "other-family"}
        broker = _StubBroker([body])
        self._assert_code(
            "reviewer_family_changed", call_sov_agent,
            "https://broker.example", SAMPLE_CALLER_VALUE, "prompt",
            opener=broker, poll_interval_s=0.01, timeout_s=5.0,
        )
        self.assertEqual(len(broker.requests), 1)

    def test_family_selected_agreement_casefold_accepted(self):
        body = _done_body(self._model_answer())
        body["selected"] = {"model_family": BROKER_FAMILY.upper()}
        broker = _StubBroker([body])
        _call_id, family, _answer = call_sov_agent(
            "https://broker.example", "unit-test-token", "prompt",
            opener=broker, poll_interval_s=0.01, timeout_s=5.0,
        )
        self.assertEqual(family, BROKER_FAMILY)

    def test_blank_author_family_rejected_by_review_with_skill(self):
        for author in ("", "   ", ",", "openai,"):
            with self.subTest(author=repr(author)):
                context = self._context()
                context["author_family"] = author
                broker = _StubBroker([_done_body(self._model_answer())])
                self._assert_code(
                    "invalid_author_family", review_with_skill,
                    context, pack_dir=PACK_DIR, base_url="https://broker.example",
                    token="unit-test-token", opener=broker,
                )
                self.assertEqual(broker.requests, [])
        context = self._context()
        del context["author_family"]
        broker = _StubBroker([_done_body(self._model_answer())])
        self._assert_code(
            "invalid_author_family", review_with_skill,
            context, pack_dir=PACK_DIR, base_url="https://broker.example",
            token="unit-test-token", opener=broker,
        )
        self.assertEqual(broker.requests, [])

    def test_fabricated_or_mismatched_ci_rejected(self):
        context = self._context()
        del context["ci"]
        broker = _StubBroker([_done_body(self._model_answer())])
        self._assert_code(
            "review_evidence_mismatch", review_with_skill,
            context, pack_dir=PACK_DIR, base_url="https://broker.example",
            token="unit-test-token", opener=broker,
        )
        self.assertEqual(len(broker.requests), 1)
        context = self._context()
        context["ci"] = _ci()
        context["ci"]["gate_stage"] = "caller-supplied-stage"
        broker = _StubBroker([_done_body(self._model_answer())])
        self._assert_code(
            "review_evidence_mismatch", review_with_skill,
            context, pack_dir=PACK_DIR, base_url="https://broker.example",
            token="unit-test-token", opener=broker,
        )
        self.assertEqual(len(broker.requests), 1)

    def test_fabricated_structured_evidence_rejected(self):
        for key in ("live_smoke", "mutation", "full_suite", "red_on_base"):
            with self.subTest(key=key):
                verdict = _base_verdict()
                verdict["evidence"][key] = {"fabricated": True}
                broker = _StubBroker([_done_body(self._model_answer(verdict))])
                self._assert_code(
                    "review_evidence_mismatch", review_with_skill,
                    self._context(), pack_dir=PACK_DIR, base_url="https://broker.example",
                    token="unit-test-token", opener=broker,
                )
                self.assertEqual(len(broker.requests), 1)

    def test_go_without_target_fields_rejected(self):
        for missing in ("pr", "head_sha", "base_sha", "files"):
            with self.subTest(missing=missing):
                context = self._context()
                del context[missing]
                broker = _StubBroker([_done_body(self._model_answer())])
                self._assert_code(
                    "review_target_mismatch", review_with_skill,
                    context, pack_dir=PACK_DIR, base_url="https://broker.example",
                    token="unit-test-token", opener=broker,
                )
                if missing == "files":
                    self.assertEqual(len(broker.requests), 0)
                else:
                    self.assertEqual(len(broker.requests), 1)
        context = self._context()
        del context["ci"]
        verdict = _base_verdict()
        verdict["evidence"] = {}
        broker = _StubBroker([_done_body(self._model_answer(verdict))])
        self._assert_code(
            "review_target_mismatch", review_with_skill,
            context, pack_dir=PACK_DIR, base_url="https://broker.example",
            token="unit-test-token", opener=broker,
        )
        self.assertEqual(len(broker.requests), 1)
        context = self._context()
        del context["files"]
        broker = _StubBroker([_done_body(self._model_answer())])
        self._assert_code(
            "review_target_mismatch", review_with_skill,
            context, pack_dir=PACK_DIR, base_url="https://broker.example",
            token="unit-test-token", opener=broker, require_files=False,
        )
        self.assertEqual(len(broker.requests), 1)

    def test_class_understates_files_rejected(self):
        context = self._context()
        context["class"] = "docs"
        context["files"] = ["boot_check.py"]
        broker = _StubBroker([_done_body(self._model_answer())])
        self._assert_code(
            "class_understates_files", review_with_skill,
            context, pack_dir=PACK_DIR, base_url="https://broker.example",
            token="unit-test-token", opener=broker,
        )
        self.assertEqual(len(broker.requests), 0)

    def test_transport_errors_fail_closed_without_leaking_token(self):
        url = "https://broker.example/v1/calls"
        failures = (
            urllib.error.HTTPError(url, 500, "Internal Error", {}, io.BytesIO(b"")),
            urllib.error.HTTPError(url, 302, "Found", {"Location": "https://evil.example/"}, io.BytesIO(b"")),
            TimeoutError("timed out"),
            urllib.error.URLError("connection refused"),
        )
        for exc in failures:
            with self.subTest(exc=type(exc).__name__):
                opener = _FailingOpener(exc)
                with self.assertRaises(ReviewSkillError) as caught:
                    call_sov_agent(
                        "https://broker.example", SAMPLE_CALLER_VALUE, "prompt",
                        opener=opener, poll_interval_s=0.01, timeout_s=5.0,
                    )
                self.assertNotIn(SAMPLE_CALLER_VALUE, str(caught.exception))
                self.assertEqual(len(opener.requests), 1)


class ScoreAndReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = load_review_pack(PACK_DIR)
        cls.other_rule = _other_rule(cls.pack)
        cls.replay_case = _select_replay_case(cls.pack)

    def _case(self):
        return {"id": "unit-case", "expected": {"verdict": "REWORK", "blocking_rules": ["E1"]}}

    def test_score_passing_case(self):
        result = score_case_result(self._case(), _rework_verdict(), self.pack)
        self.assertTrue(result["ok"])
        self.assertEqual(result["missing_rules"], [])
        self.assertEqual(result["validation_errors"], [])

    def test_score_wrong_verdict(self):
        result = score_case_result(self._case(), _base_verdict(), self.pack)
        self.assertFalse(result["ok"])
        self.assertEqual(result["actual_verdict"], "GO")
        self.assertEqual(result["expected_verdict"], "REWORK")

    def test_score_missing_blocking_rule(self):
        verdict = _rework_verdict()
        verdict["findings"] = [_finding(self.other_rule, True)]
        result = score_case_result(self._case(), verdict, self.pack)
        self.assertFalse(result["ok"])
        self.assertEqual(result["missing_rules"], ["E1"])

    def test_score_invalid_schema(self):
        verdict = _rework_verdict()
        verdict["head_sha"] = "a" * 39
        result = score_case_result(self._case(), verdict, self.pack)
        self.assertFalse(result["ok"])
        self.assertNotEqual(result["validation_errors"], [])

    def test_score_go_without_ci_evidence_rejected(self):
        verdict = _base_verdict()
        verdict["evidence"].pop("ci", None)
        case = {"id": "unit-case", "expected": {"verdict": "GO", "blocking_rules": []}}
        result = score_case_result(case, verdict, self.pack)
        self.assertFalse(result["ok"])
        self.assertNotEqual(result["validation_errors"], [])

    def test_score_post_merge_without_live_smoke_rejected(self):
        verdict = _post_merge_verdict()
        del verdict["evidence"]["live_smoke"]
        case = {"id": "unit-case", "mode": "post_merge", "expected": {"verdict": "REWORK", "blocking_rules": ["E1"]}}
        result = score_case_result(case, verdict, self.pack)
        self.assertFalse(result["ok"])
        self.assertTrue(any("live_smoke" in item for item in result["validation_errors"]))

    def test_score_missing_reviewer_family_rejected(self):
        verdict = _rework_verdict()
        verdict["reviewer"].pop("family", None)
        result = score_case_result(self._case(), verdict, self.pack)
        self.assertFalse(result["ok"])
        self.assertNotEqual(result["validation_errors"], [])

    def _assert_prompt_redacted(self, broker):
        self.assertTrue(broker.prompts)
        joined = "\n".join(broker.prompts)
        for field in ("expected", "why", "tempting_wrong_answer"):
            value = self.replay_case.get(field)
            if isinstance(value, str) and value.strip():
                self.assertNotIn(value, joined)
            elif isinstance(value, (dict, list)):
                self.assertNotIn(json.dumps(value, sort_keys=True), joined)
            if "\nREVIEW_INPUT\n" in joined:
                review_segment = joined.rsplit("\nREVIEW_INPUT\n", 1)[1]
                self.assertNotIn('"' + field + '"', review_segment)

    def test_run_replay_pass_with_stub_opener(self):
        self.assertIsNotNone(self.replay_case)
        broker = _ReplayBroker(self.replay_case, wrong=False)
        scorecard = run_replay(
            PACK_DIR, base_url="https://broker.example", token="unit-test-token",
            case_ids=[self.replay_case["id"]], author_family=AUTHOR_FAMILY, opener=broker,
        )
        self.assertTrue(scorecard["ok"])
        self.assertEqual(scorecard["passed"], 1)
        self.assertEqual(scorecard["total"], 1)
        self.assertTrue(scorecard["cases"][0]["ok"])
        self._assert_prompt_redacted(broker)

    def test_run_replay_all_fixtures_reach_stub_broker(self):
        self.assertIsNotNone(self.replay_case)
        broker = _ReplayBroker(self.replay_case, wrong=False)
        run_replay(
            PACK_DIR, base_url="https://broker.example", token="unit-test-token",
            author_family=AUTHOR_FAMILY, opener=broker,
        )
        self.assertGreaterEqual(len(broker.requests), 23)

    def test_run_replay_fail_with_stub_opener(self):
        self.assertIsNotNone(self.replay_case)
        broker = _ReplayBroker(self.replay_case, wrong=True)
        scorecard = run_replay(
            PACK_DIR, base_url="https://broker.example", token="unit-test-token",
            case_ids=[self.replay_case["id"]], author_family=AUTHOR_FAMILY, opener=broker,
        )
        self.assertFalse(scorecard["ok"])
        self.assertEqual(scorecard["passed"], 0)
        self.assertEqual(scorecard["total"], 1)
        case_result = scorecard["cases"][0]
        self.assertIs(case_result["ok"], False)
        self.assertIsNone(case_result["actual_verdict"])
        self.assertEqual(case_result["expected_verdict"], "REWORK")
        self.assertIn("validation_errors", case_result)
        self.assertTrue(
            "review_target_mismatch" in case_result["validation_errors"]
            or "review_evidence_mismatch" in case_result["validation_errors"]
        )
        self._assert_prompt_redacted(broker)

    def test_run_replay_gen4_with_stub_opener(self):
        self.assertIsNotNone(self.replay_case)
        broker = _ReplayBroker(self.replay_case, wrong=False)
        scorecard = run_replay(
            PACK_DIR, base_url="https://broker.example", token="unit-test-token",
            case_ids=[self.replay_case["id"]], author_family=AUTHOR_FAMILY,
            opener=broker, api_mode="gen4",
        )
        self.assertTrue(scorecard["ok"])
        payload = json.loads(broker.requests[0].data.decode("utf-8"))
        self.assertEqual(payload["schema_version"], 1)
        self._assert_prompt_redacted(broker)

    def test_run_replay_invalid_api_mode_fails_closed(self):
        self.assertIsNotNone(self.replay_case)
        broker = _ReplayBroker(self.replay_case, wrong=False)
        scorecard = run_replay(
            PACK_DIR, base_url="https://broker.example", token="unit-test-token",
            case_ids=[self.replay_case["id"]], author_family=AUTHOR_FAMILY,
            opener=broker, api_mode="bogus",
        )
        self.assertFalse(scorecard["ok"])
        self.assertEqual(scorecard["passed"], 0)

    def _run_main(self, wrong):
        self.assertIsNotNone(self.replay_case)
        expected = self.replay_case
        captured_tokens = []

        def fake_review(context, *, pack_dir, base_url, token, select=None,
                        timeout_s=180.0, opener=None, api_mode="v1", require_files=True, allow_prose_rework_evidence=False):
            captured_tokens.append(token)
            verdict = _verdict_for_case(context, expected, wrong=wrong)
            verdict["reviewer"] = {
                "family": BROKER_FAMILY,
                "model": "stub-model",
                "call_id": "7" * 32,
                "author_family": context.get("author_family", "test-author"),
            }
            return verdict

        with tempfile.TemporaryDirectory() as tmp:
            fixture_path = Path(tmp) / "token"
            with fixture_path.open("w", encoding="ascii") as handle:
                handle.write(SAMPLE_CALLER_VALUE + "\n")
            fixture_path.chmod(0o400)
            argv = [
                "--pack-dir", str(PACK_DIR),
                "--url", "https://broker.example",
                "--token-file", str(fixture_path),
                "--case", expected["id"],
            ]
            with unittest.mock.patch.object(rm_replay_module, "review_with_skill", fake_review):
                with io.StringIO() as out:
                    with redirect_stdout(out):
                        code = rm_replay_module.main(argv)
                    output = out.getvalue()
        return code, output, captured_tokens

    def test_main_exits_zero_on_pass_without_leaking_token(self):
        code, output, captured = self._run_main(wrong=False)
        self.assertEqual(code, 0)
        self.assertEqual(captured, [SAMPLE_CALLER_VALUE])
        self.assertNotIn(SAMPLE_CALLER_VALUE, output)
        self.assertTrue(json.loads(output)["ok"])

    def test_main_exits_one_on_fail_without_leaking_token(self):
        code, output, captured = self._run_main(wrong=True)
        self.assertEqual(code, 1)
        self.assertEqual(captured, [SAMPLE_CALLER_VALUE])
        self.assertNotIn(SAMPLE_CALLER_VALUE, output)
        self.assertFalse(json.loads(output)["ok"])

    def test_main_passes_api_mode_gen4_to_run_replay(self):
        self.assertIsNotNone(self.replay_case)
        captured = {}

        def fake_run_replay(*args, **kwargs):
            captured["args"] = args
            captured.update(kwargs)
            return {"ok": True, "passed": 1, "total": 1, "cases": [{"id": self.replay_case["id"], "ok": True}]}

        with tempfile.TemporaryDirectory() as tmp:
            fixture_path = Path(tmp) / "token"
            fixture_path.write_text(SAMPLE_CALLER_VALUE + "\n", encoding="ascii")
            fixture_path.chmod(0o400)
            argv = [
                "--pack-dir", str(PACK_DIR),
                "--url", "https://broker.example",
                "--token-file", str(fixture_path),
                "--case", self.replay_case["id"],
                "--api-mode", "gen4",
            ]
            out = io.StringIO()
            with unittest.mock.patch.object(rm_replay_module, "run_replay", fake_run_replay):
                with redirect_stdout(out):
                    code = rm_replay_module.main(argv)
        self.assertEqual(code, 0)
        self.assertEqual(captured.get("api_mode"), "gen4")
        self.assertNotIn(SAMPLE_CALLER_VALUE, out.getvalue())

    def test_main_rejects_fallback_family_flag(self):
        argv = [
            "--pack-dir", str(PACK_DIR),
            "--url", "https://broker.example",
            "--token-file", "/tmp/unused-token",
            "--fallback-family", "openai",
        ]
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = rm_replay_module.main(argv)
        except SystemExit as exc:
            self.assertNotEqual(exc.code, 0)
        else:
            self.assertNotEqual(code, 0)
        self.assertNotIn(SAMPLE_CALLER_VALUE, out.getvalue() + err.getvalue())

    def test_transport_error_with_stub_opener_exits_nonzero_without_token(self):
        self.assertIsNotNone(self.replay_case)
        url = "https://broker.example/v1/calls"
        opener = _FailingOpener(
            urllib.error.HTTPError(url, 503, "Unavailable", {}, io.BytesIO(b""))
        )
        scorecard = run_replay(
            PACK_DIR, base_url="https://broker.example", token=SAMPLE_CALLER_VALUE,
            case_ids=[self.replay_case["id"]], author_family=AUTHOR_FAMILY, opener=opener,
        )
        self.assertFalse(scorecard["ok"])
        self.assertEqual(scorecard["passed"], 0)
        self.assertNotIn(SAMPLE_CALLER_VALUE, json.dumps(scorecard, sort_keys=True))
        self.assertEqual(len(opener.requests), 1)


if __name__ == "__main__":
    unittest.main()
