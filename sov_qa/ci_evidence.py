"""CI evidence plumbing for sov-qa.

Stdlib-only, fail-closed helpers for emitting and extracting verified CI
evidence markers from GitHub check-run output.
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

_MARKER_PREFIX = "<!-- sov-qa-ci-evidence-v1:"
_MARKER_RE = re.compile(r"<!-- sov-qa-ci-evidence-v1:\s*(.*?)\s*-->", re.DOTALL)
_SHA40_RE = re.compile(r"[0-9a-f]{40}")
_ERROR_CODE = "invalid_ci_evidence"
_ALLOWED_TOP_LEVEL_KEYS = {
    "head_sha",
    "tested_main_sha",
    "integration_result_ref",
    "red_on_base",
    "full_suite",
    "mutation",
}
_SECTION_KEYS = (
    "tested_main_sha",
    "integration_result_ref",
    "red_on_base",
    "full_suite",
    "mutation",
)
_MUTANT_KINDS = {"raise", "if", "while", "return"}
_EXCLUDED_CHECK_RUN_NAME = "review/cross-family"
_EXCLUDED_APP_ID = 6029924


class CiEvidenceError(RuntimeError):
    """Raised with a fixed, non-secret error code for invalid CI evidence."""

    def __init__(self, code: str = _ERROR_CODE) -> None:
        super().__init__(code)
        self.code = code


def _fail() -> None:
    raise CiEvidenceError(_ERROR_CODE)


def parse_unittest_summary(text: str) -> dict:
    """Parse a single unittest result block from a log."""
    if type(text) is not str:
        _fail()
    runs = list(re.finditer(
        r"^Ran ([0-9]+) tests? in [0-9]+(?:\.[0-9]+)?s[ \t]*\r?$",
        text,
        re.MULTILINE,
    ))
    if len(runs) != 1:
        _fail()
    run = runs[0]
    summary = re.match(
        r"\r?\n(?:[ \t]*\r?\n)*(OK|FAILED)(?: \(([^\r\n()]*)\))?[ \t]*(?:\r?\n|$)",
        text[run.end():],
    )
    if summary is None:
        _fail()
    status, detail = summary.groups()
    counters = {}
    try:
        ran = int(run[1])
        if detail is not None:
            for item in detail.split(", "):
                counter = re.fullmatch(
                    r"(failures|errors|skipped|expected failures|unexpected successes)=([0-9]+)",
                    item,
                )
                if counter is None or counter[1] in counters:
                    _fail()
                counters[counter[1]] = int(counter[2])
    except ValueError:
        _fail()
    bad_counts = ("failures", "errors", "unexpected successes")
    ok = status == "OK"
    if ok:
        if any(name in counters for name in bad_counts):
            _fail()
    elif not any(counters.get(name, 0) for name in bad_counts):
        _fail()
    return {"ran": ran, "ok": ok, "skipped": counters.get("skipped", 0)}


def _is_sha40(value: object) -> bool:
    return type(value) is str and _SHA40_RE.fullmatch(value) is not None


def _check_finite(value: object) -> None:
    if type(value) is float:
        if not math.isfinite(value):
            _fail()
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                _fail()
            _check_finite(key)
            _check_finite(item)
        return
    if type(value) is list:
        for item in value:
            _check_finite(item)
        return
    if type(value) is str:
        if "-->" in value:
            _fail()
        try:
            value.encode("utf-8")
        except UnicodeError:
            _fail()
        return
    if value is not None and type(value) not in (bool, int):
        _fail()


def _require_exact_keys(value: dict, expected: set[str]) -> None:
    if set(value.keys()) != expected:
        _fail()


def _require_non_negative_int(value: object) -> int:
    if type(value) is not int or value < 0:
        _fail()
    return int(value)


def _validate_integration_result_ref(value: object) -> str:
    if type(value) is not str or not value.strip():
        _fail()
    if value != value.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        _fail()
    if value.startswith("//") or "\\" in value:
        _fail()
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", value):
        if any(ch.isspace() for ch in value):
            _fail()
        try:
            parsed = urlparse(value)
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            _fail()
        if parsed.scheme not in {"http", "https"} or not hostname or parsed.username is not None:
            _fail()
        if port == 0:
            _fail()
    elif "://" in value:
        _fail()
    return value


def _validate_red_on_base(value: object) -> dict:
    if type(value) is not dict:
        _fail()
    _require_exact_keys(value, {"failures", "errors", "passed_on_base"})
    _require_non_negative_int(value["failures"])
    _require_non_negative_int(value["errors"])
    passed = value["passed_on_base"]
    if type(passed) is not list:
        _fail()
    for item in passed:
        if type(item) is not str:
            _fail()
    return copy.deepcopy(value)


def _validate_full_suite(value: object) -> dict:
    if type(value) is not dict:
        _fail()
    _require_exact_keys(value, {"ran", "ok", "skipped"})
    _require_non_negative_int(value["ran"])
    _require_non_negative_int(value["skipped"])
    if type(value["ok"]) is not bool:
        _fail()
    return copy.deepcopy(value)


def _validate_mutant(value: object) -> None:
    if type(value) is not dict:
        _fail()
    for key, item in value.items():
        if type(key) is not str:
            _fail()
        _check_finite(item)
    if "file" in value and (type(value["file"]) is not str or not value["file"].strip()):
        _fail()
    if "kind" in value and (type(value["kind"]) is not str or value["kind"] not in _MUTANT_KINDS):
        _fail()
    if "line" in value and type(value["line"]) is not int:
        _fail()
    if "new_line" in value and type(value["new_line"]) is not bool:
        _fail()


def _validate_mutation(value: object) -> dict:
    if type(value) is not dict:
        _fail()
    _require_exact_keys(value, {"tool", "mutants", "killed", "survivors", "crash_not_kill"})
    if type(value["tool"]) is not str or not value["tool"].strip():
        _fail()
    _require_non_negative_int(value["mutants"])
    _require_non_negative_int(value["killed"])
    for field in ("survivors", "crash_not_kill"):
        items = value[field]
        if type(items) is not list:
            _fail()
        for item in items:
            _validate_mutant(item)
    return copy.deepcopy(value)


def validate_evidence_payload(payload, *, expected_head_sha) -> dict:
    """Validate a CI evidence payload strictly and return a deep copy."""
    if not _is_sha40(expected_head_sha):
        _fail()
    if type(payload) is not dict:
        _fail()
    _check_finite(payload)
    if "head_sha" not in payload:
        _fail()
    if set(payload.keys()) - _ALLOWED_TOP_LEVEL_KEYS:
        _fail()
    if not _is_sha40(payload.get("head_sha")):
        _fail()
    if payload.get("head_sha") != expected_head_sha:
        _fail()
    validated: dict = {"head_sha": payload["head_sha"]}
    if "tested_main_sha" in payload:
        if not _is_sha40(payload["tested_main_sha"]):
            _fail()
        validated["tested_main_sha"] = payload["tested_main_sha"]
    if "integration_result_ref" in payload:
        validated["integration_result_ref"] = _validate_integration_result_ref(payload["integration_result_ref"])
    if "red_on_base" in payload:
        validated["red_on_base"] = _validate_red_on_base(payload["red_on_base"])
    if "full_suite" in payload:
        validated["full_suite"] = _validate_full_suite(payload["full_suite"])
    if "mutation" in payload:
        validated["mutation"] = _validate_mutation(payload["mutation"])
    return validated


def format_ci_evidence_marker(payload) -> str:
    """Validate *payload* and return the exact CI evidence marker block."""
    if type(payload) is not dict:
        _fail()
    head_sha = payload.get("head_sha")
    if not _is_sha40(head_sha):
        _fail()
    try:
        validated = validate_evidence_payload(payload, expected_head_sha=head_sha)
        encoded = json.dumps(validated, separators=(",", ":"), sort_keys=True, allow_nan=False, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        _fail()
    encoded = encoded.replace("sov-qa-ci-evidence-v1:", r"\u0073ov-qa-ci-evidence-v1:")
    return f"<!-- sov-qa-ci-evidence-v1: {encoded} -->"


def _reject_json_constant(_value: str):
    raise CiEvidenceError(_ERROR_CODE)


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail()
        result[key] = value
    return result


def _parse_marker_payload(raw: str, *, head_sha: str) -> dict:
    try:
        parsed = json.loads(raw, parse_constant=_reject_json_constant, object_pairs_hook=_unique_json_object)
        return validate_evidence_payload(parsed, expected_head_sha=head_sha)
    except (TypeError, ValueError, RecursionError):
        _fail()


def _payloads_from_text(text: str, *, head_sha: str) -> list[dict]:
    token = "sov-qa-ci-evidence-v1:"
    payloads: list[dict] = []
    offset = 0
    for match in _MARKER_RE.finditer(text):
        raw = match.group(1)
        if text.find(token, offset, match.start()) != -1 or _MARKER_PREFIX in raw:
            _fail()
        payloads.append(_parse_marker_payload(raw, head_sha=head_sha))
        offset = match.end()
    if text.find(token, offset) != -1:
        _fail()
    return payloads


def extract_ci_evidence_from_check_runs(check_runs, *, head_sha) -> dict:
    """Extract verified CI evidence sections from successful check-runs only."""
    if not _is_sha40(head_sha):
        _fail()
    if type(check_runs) is not list:
        _fail()
    extracted: dict = {}
    for run in check_runs:
        if type(run) is not dict:
            continue
        if run.get("head_sha") != head_sha:
            continue
        if run.get("name") == _EXCLUDED_CHECK_RUN_NAME:
            continue
        app = run.get("app")
        if type(app) is dict and type(app.get("id")) is int and app["id"] == _EXCLUDED_APP_ID:
            continue
        if run.get("conclusion") != "success":
            continue
        if run.get("status") != "completed":
            continue
        output = run.get("output")
        if type(output) is not dict:
            continue
        for field in ("summary", "text"):
            text = output.get(field)
            if type(text) is not str:
                continue
            for payload in _payloads_from_text(text, head_sha=head_sha):
                for section in _SECTION_KEYS:
                    if section not in payload:
                        continue
                    if section in extracted and extracted[section] != payload[section]:
                        _fail()
                    extracted[section] = copy.deepcopy(payload[section])
    return extracted


def build_red_on_base_from_gate(red_green_result: dict) -> dict:
    """Convert run_red_green_gate JSON output into a red_on_base section."""
    if type(red_green_result) is not dict:
        _fail()
    _check_finite(red_green_result)
    verified = red_green_result.get("verified_red_tests")
    if verified is None:
        verified = red_green_result.get("verified_red", red_green_result.get("red_tests", []))
    errored = red_green_result.get("errored_on_base")
    if errored is None:
        errored = red_green_result.get("errors_on_base", red_green_result.get("errored", []))
    passed = red_green_result.get("passed_on_base", [])
    if type(verified) is not list or type(errored) is not list or type(passed) is not list:
        _fail()
    for item in passed:
        if type(item) is not str:
            _fail()
    return {"failures": len(verified), "errors": len(errored), "passed_on_base": list(passed)}


def _load_json_file(path: str):
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        _fail()
    try:
        return json.loads(raw, parse_constant=_reject_json_constant, object_pairs_hook=_unique_json_object)
    except CiEvidenceError:
        raise
    except (TypeError, ValueError, RecursionError):
        _fail()


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise CiEvidenceError(_ERROR_CODE)


def _parse_full_suite_ok(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    raise CiEvidenceError(_ERROR_CODE)


def main(argv=None) -> int:
    parser = _ArgumentParser(prog="ci_evidence", add_help=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--tested-main-sha")
    parser.add_argument("--integration-result-ref")
    parser.add_argument("--red-green-json")
    parser.add_argument("--full-suite-ran", type=int)
    parser.add_argument("--full-suite-ok")
    parser.add_argument("--full-suite-skipped", type=int)
    parser.add_argument("--unittest-log")
    parser.add_argument("--mutation-json")
    parser.add_argument("--append-summary")
    try:
        args = parser.parse_args(argv)
        payload: dict = {"head_sha": args.head_sha}
        if args.tested_main_sha is not None:
            payload["tested_main_sha"] = args.tested_main_sha
        if args.integration_result_ref is not None:
            payload["integration_result_ref"] = args.integration_result_ref
        if args.red_green_json is not None:
            gate_result = _load_json_file(args.red_green_json)
            payload["red_on_base"] = build_red_on_base_from_gate(gate_result)
        full_suite_values = (args.full_suite_ran, args.full_suite_ok, args.full_suite_skipped)
        if args.unittest_log is not None:
            if any(value is not None for value in full_suite_values):
                _fail()
            try:
                log = Path(args.unittest_log).read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                _fail()
            payload["full_suite"] = parse_unittest_summary(log)
        elif any(value is not None for value in full_suite_values):
            if any(value is None for value in full_suite_values):
                _fail()
            payload["full_suite"] = {
                "ran": args.full_suite_ran,
                "ok": _parse_full_suite_ok(args.full_suite_ok),
                "skipped": args.full_suite_skipped,
            }
        if args.mutation_json is not None:
            mutation_data = _load_json_file(args.mutation_json)
            if type(mutation_data) is dict and type(mutation_data.get("mutation")) is dict:
                if set(mutation_data) == {"mutation"}:
                    mutation_data = mutation_data["mutation"]
                elif (set(mutation_data) == {"ok", "stage", "mutation"}
                      and type(mutation_data["ok"]) is bool
                      and mutation_data["stage"] in (
                          "mutation_verified", "mutation_survivors",
                          "mutation_crash_not_kill", "baseline_failed", "no_mutants",
                      )
                      and mutation_data["ok"] == (mutation_data["stage"] in ("mutation_verified", "no_mutants"))):
                    mutation_data = mutation_data["mutation"]
            payload["mutation"] = mutation_data
        marker = format_ci_evidence_marker(payload)
        print(marker)
        if args.append_summary is not None:
            try:
                with Path(args.append_summary).open("a", encoding="utf-8") as handle:
                    handle.write(marker + "\n")
            except OSError:
                _fail()
        return 0
    except CiEvidenceError:
        print(_ERROR_CODE, file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError, RecursionError):
        print(_ERROR_CODE, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
